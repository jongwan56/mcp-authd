package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const proactiveRefreshMargin = 60 * time.Second

type LoginRequiredError struct {
	ServerName string
	Detail     string
}

func (e *LoginRequiredError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("OAuth login required for %q (%s). Run: mcp-authd login %s", e.ServerName, e.Detail, e.ServerName)
	}
	return fmt.Sprintf("OAuth login required for %q. Run: mcp-authd login %s", e.ServerName, e.ServerName)
}

type ProtectedResourceMetadata struct {
	Resource             string   `json:"resource,omitempty"`
	AuthorizationServers []string `json:"authorization_servers,omitempty"`
	ScopesSupported      []string `json:"scopes_supported,omitempty"`
}

type AuthServerMetadata struct {
	Issuer                        string   `json:"issuer,omitempty"`
	AuthorizationEndpoint         string   `json:"authorization_endpoint,omitempty"`
	TokenEndpoint                 string   `json:"token_endpoint,omitempty"`
	RegistrationEndpoint          string   `json:"registration_endpoint,omitempty"`
	ScopesSupported               []string `json:"scopes_supported,omitempty"`
	GrantTypesSupported           []string `json:"grant_types_supported,omitempty"`
	TokenEndpointAuthMethods      []string `json:"token_endpoint_auth_methods_supported,omitempty"`
	CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported,omitempty"`
}

type DiscoveryState struct {
	AuthorizationServerURL string                     `json:"authorizationServerUrl"`
	ResourceMetadataURL    string                     `json:"resourceMetadataUrl,omitempty"`
	ResourceMetadata       *ProtectedResourceMetadata `json:"resourceMetadata,omitempty"`
	AuthServerMetadata     *AuthServerMetadata        `json:"authorizationServerMetadata,omitempty"`
}

type StoredClient struct {
	ClientID                string   `json:"client_id"`
	ClientSecret            string   `json:"client_secret,omitempty"`
	RedirectURIs            []string `json:"redirect_uris,omitempty"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method,omitempty"`
	Issuer                  string   `json:"issuer,omitempty"`
	Static                  bool     `json:"static,omitempty"`
}

type StoredTokens struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type,omitempty"`
	RefreshToken string `json:"refresh_token,omitempty"`
	ExpiresIn    int64  `json:"expires_in,omitempty"`
	Scope        string `json:"scope,omitempty"`
	Issuer       string `json:"issuer,omitempty"`
	SavedAtUnix  int64  `json:"saved_at_unix,omitempty"`
	Static       bool   `json:"static,omitempty"`
}

type AuthStatus struct {
	AuthMode              string  `json:"authMode"`
	LoggedIn              bool    `json:"loggedIn"`
	HasRefreshToken       bool    `json:"hasRefreshToken"`
	HasClientRegistration bool    `json:"hasClientRegistration"`
	Scope                 *string `json:"scope"`
	Issuer                *string `json:"issuer"`
	SavedAt               *string `json:"savedAt"`
	ExpiresAt             *string `json:"expiresAt"`
}

type wwwAuthParams struct {
	ResourceMetadataURL string
	Scope               string
	Error               string
}

var wwwAuthParamRe = regexp.MustCompile(`([a-zA-Z0-9_-]+)=(?:"([^"]*)"|([^\s,]*))`)

func parseWWWAuthenticate(header string) wwwAuthParams {
	var out wwwAuthParams
	for _, m := range wwwAuthParamRe.FindAllStringSubmatch(header, -1) {
		key := strings.ToLower(m[1])
		val := m[2]
		if val == "" {
			val = m[3]
		}
		switch key {
		case "resource_metadata":
			out.ResourceMetadataURL = val
		case "scope":
			out.Scope = val
		case "error":
			out.Error = val
		}
	}
	return out
}

func randomBase64URL(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func pkceS256Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func fetchJSON(ctx context.Context, client *http.Client, rawURL string, dst any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return resp.StatusCode, fmt.Errorf("decode %s: %w", rawURL, err)
	}
	return resp.StatusCode, nil
}

func probeWWWAuthenticate(ctx context.Context, client *http.Client, serverURL string) wwwAuthParams {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	payload := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"mcp-authd","version":%q}}}`, appVersion)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, serverURL, strings.NewReader(payload))
	if err != nil {
		return wwwAuthParams{}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := client.Do(req)
	if err != nil {
		return wwwAuthParams{}
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode == http.StatusUnauthorized {
		return parseWWWAuthenticate(resp.Header.Get("WWW-Authenticate"))
	}
	return wwwAuthParams{}
}

func discoverProtectedResource(ctx context.Context, client *http.Client, serverURL, explicitMetaURL string) (*ProtectedResourceMetadata, string) {
	var candidates []string
	if explicitMetaURL != "" {
		candidates = append(candidates, explicitMetaURL)
	}
	if u, err := url.Parse(serverURL); err == nil {
		origin := u.Scheme + "://" + u.Host
		cleanPath := strings.TrimRight(u.Path, "/")
		if cleanPath != "" {
			candidates = append(candidates, origin+"/.well-known/oauth-protected-resource"+cleanPath)
		}
		candidates = append(candidates, origin+"/.well-known/oauth-protected-resource")
	}
	for _, c := range candidates {
		var prm ProtectedResourceMetadata
		if _, err := fetchJSON(ctx, client, c, &prm); err == nil {
			return &prm, c
		}
	}
	return nil, explicitMetaURL
}

func discoverAuthServer(ctx context.Context, client *http.Client, authServerURL string) (*AuthServerMetadata, error) {
	u, err := url.Parse(authServerURL)
	if err != nil {
		return nil, err
	}
	origin := u.Scheme + "://" + u.Host
	cleanPath := strings.TrimRight(u.Path, "/")

	var candidates []string
	if cleanPath != "" {
		candidates = append(candidates,
			origin+"/.well-known/oauth-authorization-server"+cleanPath,
			origin+"/.well-known/openid-configuration"+cleanPath,
			origin+cleanPath+"/.well-known/openid-configuration",
		)
	} else {
		candidates = append(candidates,
			origin+"/.well-known/oauth-authorization-server",
			origin+"/.well-known/openid-configuration",
		)
	}
	for _, c := range candidates {
		var meta AuthServerMetadata
		if _, err := fetchJSON(ctx, client, c, &meta); err == nil && meta.TokenEndpoint != "" {
			return &meta, nil
		}
	}
	return nil, fmt.Errorf("failed to discover OAuth authorization server metadata for %s", authServerURL)
}

func discoverOAuth(ctx context.Context, client *http.Client, serverURL, resourceMetadataURL string) (*DiscoveryState, error) {
	prm, usedMetaURL := discoverProtectedResource(ctx, client, serverURL, resourceMetadataURL)
	var authServerURL string
	if prm != nil && len(prm.AuthorizationServers) > 0 {
		authServerURL = prm.AuthorizationServers[0]
	} else {
		u, err := url.Parse(serverURL)
		if err != nil {
			return nil, err
		}
		authServerURL = u.Scheme + "://" + u.Host
	}
	asMeta, err := discoverAuthServer(ctx, client, authServerURL)
	if err != nil {
		return nil, err
	}
	return &DiscoveryState{
		AuthorizationServerURL: authServerURL,
		ResourceMetadataURL:    usedMetaURL,
		ResourceMetadata:       prm,
		AuthServerMetadata:     asMeta,
	}, nil
}

func resourceIndicator(serverURL string, prm *ProtectedResourceMetadata) string {
	if prm != nil && prm.Resource != "" {
		return prm.Resource
	}
	return serverURL
}

func selectClientAuthMethod(cl *StoredClient, supported []string) string {
	if cl.ClientSecret == "" {
		return "none"
	}
	if cl.TokenEndpointAuthMethod != "" && (len(supported) == 0 || slices.Contains(supported, cl.TokenEndpointAuthMethod)) {
		return cl.TokenEndpointAuthMethod
	}
	if len(supported) == 0 || slices.Contains(supported, "client_secret_basic") {
		return "client_secret_basic"
	}
	if slices.Contains(supported, "client_secret_post") {
		return "client_secret_post"
	}
	return "none"
}

func selectRegistrationGrantTypes(supported []string) []string {
	desired := []string{"authorization_code", "refresh_token"}
	if len(supported) == 0 {
		return desired
	}
	var out []string
	for _, g := range desired {
		if slices.Contains(supported, g) {
			out = append(out, g)
		}
	}
	if len(out) == 0 {
		return []string{"authorization_code"}
	}
	return out
}

func selectRegistrationAuthMethod(supported []string) string {
	if len(supported) == 0 || slices.Contains(supported, "none") {
		return "none"
	}
	if slices.Contains(supported, "client_secret_post") {
		return "client_secret_post"
	}
	if slices.Contains(supported, "client_secret_basic") {
		return "client_secret_basic"
	}
	return supported[0]
}

func registerDynamicClient(ctx context.Context, client *http.Client, disc *DiscoveryState, redirectURI, clientName, scope string) (*StoredClient, error) {
	if disc.AuthServerMetadata == nil || disc.AuthServerMetadata.RegistrationEndpoint == "" {
		return nil, fmt.Errorf("authorization server %s does not advertise a registration_endpoint", disc.AuthorizationServerURL)
	}
	if clientName == "" {
		clientName = "mcp-authd"
	}
	reqBody := map[string]any{
		"client_name":                clientName,
		"redirect_uris":              []string{redirectURI},
		"grant_types":                selectRegistrationGrantTypes(disc.AuthServerMetadata.GrantTypesSupported),
		"response_types":             []string{"code"},
		"token_endpoint_auth_method": selectRegistrationAuthMethod(disc.AuthServerMetadata.TokenEndpointAuthMethods),
	}
	if scope != "" {
		reqBody["scope"] = scope
	}
	data, err := json.Marshal(reqBody)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, disc.AuthServerMetadata.RegistrationEndpoint, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("dynamic client registration failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var reg StoredClient
	if err := json.Unmarshal(body, &reg); err != nil {
		return nil, fmt.Errorf("decode client registration: %w", err)
	}
	if reg.ClientID == "" {
		return nil, errors.New("dynamic client registration returned empty client_id")
	}
	if len(reg.RedirectURIs) == 0 {
		reg.RedirectURIs = []string{redirectURI}
	}
	reg.Issuer = disc.AuthorizationServerURL
	return &reg, nil
}

type oauthTokenError struct {
	StatusCode int
	ErrCode    string
	ErrDesc    string
}

func (e *oauthTokenError) Error() string {
	if e.ErrDesc != "" {
		return fmt.Sprintf("OAuth token error (HTTP %d, %s): %s", e.StatusCode, e.ErrCode, e.ErrDesc)
	}
	if e.ErrCode != "" {
		return fmt.Sprintf("OAuth token error (HTTP %d, %s)", e.StatusCode, e.ErrCode)
	}
	return fmt.Sprintf("OAuth token error (HTTP %d)", e.StatusCode)
}

func postTokenEndpoint(ctx context.Context, client *http.Client, disc *DiscoveryState, cl *StoredClient, form url.Values) (*StoredTokens, error) {
	if disc.AuthServerMetadata == nil || disc.AuthServerMetadata.TokenEndpoint == "" {
		return nil, errors.New("missing token_endpoint in discovery metadata")
	}
	method := selectClientAuthMethod(cl, disc.AuthServerMetadata.TokenEndpointAuthMethods)
	if method != "client_secret_basic" {
		form.Set("client_id", cl.ClientID)
		if method == "client_secret_post" && cl.ClientSecret != "" {
			form.Set("client_secret", cl.ClientSecret)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, disc.AuthServerMetadata.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if method == "client_secret_basic" {
		req.SetBasicAuth(cl.ClientID, cl.ClientSecret)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errPayload struct {
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
		}
		_ = json.Unmarshal(body, &errPayload)
		return nil, &oauthTokenError{
			StatusCode: resp.StatusCode,
			ErrCode:    errPayload.Error,
			ErrDesc:    errPayload.ErrorDescription,
		}
	}
	var tok StoredTokens
	if err := json.Unmarshal(body, &tok); err != nil {
		return nil, fmt.Errorf("decode token response: %w", err)
	}
	if tok.AccessToken == "" {
		return nil, errors.New("token endpoint returned empty access_token")
	}
	tok.Issuer = disc.AuthorizationServerURL
	tok.SavedAtUnix = time.Now().Unix()
	return &tok, nil
}

func inspectAuthStatus(store SecretStore, serverName string) AuthStatus {
	var tok StoredTokens
	hasTok, _ := store.GetJSON(tokensAccount(serverName), &tok)
	var cl StoredClient
	hasCl, _ := store.GetJSON(clientAccount(serverName), &cl)

	authMode := "none"
	switch {
	case hasTok && tok.Static:
		authMode = "static-token"
	case hasCl && cl.Static:
		authMode = "oauth-static"
	case hasCl && cl.ClientID != "":
		authMode = "oauth-dcr"
	case hasTok && tok.AccessToken != "":
		authMode = "oauth-dcr"
	}

	st := AuthStatus{
		AuthMode:              authMode,
		LoggedIn:              hasTok && tok.AccessToken != "",
		HasRefreshToken:       hasTok && tok.RefreshToken != "",
		HasClientRegistration: hasCl && cl.ClientID != "",
	}
	if hasTok && tok.Scope != "" {
		v := tok.Scope
		st.Scope = &v
	}
	if hasTok && tok.Issuer != "" {
		v := tok.Issuer
		st.Issuer = &v
	} else if hasCl && cl.Issuer != "" {
		v := cl.Issuer
		st.Issuer = &v
	}
	if hasTok && tok.SavedAtUnix > 0 {
		saved := time.Unix(tok.SavedAtUnix, 0).UTC().Format(time.RFC3339)
		st.SavedAt = &saved
		if tok.ExpiresIn > 0 {
			exp := time.Unix(tok.SavedAtUnix+tok.ExpiresIn, 0).UTC().Format(time.RFC3339)
			st.ExpiresAt = &exp
		}
	}
	return st
}

func clearServerCredentials(store SecretStore, serverName string) error {
	var firstErr error
	if err := store.Delete(tokensAccount(serverName)); err != nil && firstErr == nil {
		firstErr = err
	}
	if err := store.Delete(clientAccount(serverName)); err != nil && firstErr == nil {
		firstErr = err
	}
	deleteDiscoveryCache(serverName)
	return firstErr
}

func setStaticToken(store SecretStore, serverName, accessToken string, expiresIn int64) (*AuthStatus, error) {
	accessToken = strings.TrimSpace(accessToken)
	if accessToken == "" {
		return nil, errors.New("empty bearer token")
	}
	tok := StoredTokens{
		AccessToken: accessToken,
		TokenType:   "Bearer",
		ExpiresIn:   expiresIn,
		SavedAtUnix: time.Now().Unix(),
		Static:      true,
	}
	if err := store.SetJSON(tokensAccount(serverName), &tok); err != nil {
		return nil, err
	}
	st := inspectAuthStatus(store, serverName)
	return &st, nil
}

func saveStaticClient(store SecretStore, serverName, clientID, clientSecret string) error {
	if strings.TrimSpace(clientID) == "" {
		return errors.New("empty client_id")
	}
	var existing StoredClient
	_, _ = store.GetJSON(clientAccount(serverName), &existing)
	if clientSecret == "" && existing.ClientID == clientID {
		clientSecret = existing.ClientSecret
	}
	cl := StoredClient{
		ClientID:     strings.TrimSpace(clientID),
		ClientSecret: strings.TrimSpace(clientSecret),
		RedirectURIs: existing.RedirectURIs,
		Issuer:       existing.Issuer,
		Static:       true,
	}
	return store.SetJSON(clientAccount(serverName), &cl)
}

type LoginOptions struct {
	Scope        string
	ClientID     string
	ClientSecret string
	CallbackHost string
	CallbackPort int
	NoOpen       bool
	Force        bool
	OpenURL      func(string) error
	Timeout      time.Duration
}

func openBrowserURL(raw string) error {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("/usr/bin/open", raw).Start()
	case "linux":
		if path, err := exec.LookPath("xdg-open"); err == nil {
			return exec.Command(path, raw).Start()
		}
		if path, err := exec.LookPath("wslview"); err == nil {
			return exec.Command(path, raw).Start()
		}
		return errors.New("neither xdg-open nor wslview found in PATH")
	default:
		return fmt.Errorf("auto-open browser not supported on %s", runtime.GOOS)
	}
}

func loginServer(ctx context.Context, store SecretStore, client *http.Client, serverName string, srv ServerConfig, opts LoginOptions) (*AuthStatus, error) {
	if opts.Timeout == 0 {
		opts.Timeout = 3 * time.Minute
	}
	if opts.OpenURL == nil {
		opts.OpenURL = openBrowserURL
	}

	if opts.Force {
		_ = store.Delete(tokensAccount(serverName))
	}

	var existingClient StoredClient
	hasExistingClient, _ := store.GetJSON(clientAccount(serverName), &existingClient)

	callbackHost := opts.CallbackHost
	if callbackHost == "" {
		callbackHost = srv.CallbackHost
	}
	if callbackHost == "" && hasExistingClient && len(existingClient.RedirectURIs) > 0 {
		if u, err := url.Parse(existingClient.RedirectURIs[0]); err == nil && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost") {
			callbackHost = u.Hostname()
		}
	}
	if callbackHost == "" {
		callbackHost = "127.0.0.1"
	}
	if _, err := validateCallbackHost(callbackHost); err != nil {
		return nil, err
	}

	preferredPort := opts.CallbackPort
	if preferredPort == 0 {
		preferredPort = srv.CallbackPort
	}
	if preferredPort == 0 && hasExistingClient && len(existingClient.RedirectURIs) > 0 {
		if u, err := url.Parse(existingClient.RedirectURIs[0]); err == nil && (u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost") && u.Port() != "" {
			if p, err := strconv.Atoi(u.Port()); err == nil && p > 0 {
				preferredPort = p
			}
		}
	}
	if preferredPort == 0 {
		preferredPort = defaultCallbackPort
	}

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", preferredPort))
	if err != nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, fmt.Errorf("listen callback server: %w", err)
		}
	}
	defer ln.Close()

	actualPort := ln.Addr().(*net.TCPAddr).Port
	redirectURI := fmt.Sprintf("http://%s:%d/callback", callbackHost, actualPort)

	probe := probeWWWAuthenticate(ctx, client, srv.URL)
	disc, err := discoverOAuth(ctx, client, srv.URL, probe.ResourceMetadataURL)
	if err != nil {
		return nil, err
	}
	_ = saveDiscoveryCache(serverName, disc)

	effectiveScope := opts.Scope
	if effectiveScope == "" {
		effectiveScope = srv.Scope
	}
	if effectiveScope == "" {
		effectiveScope = probe.Scope
	}
	if effectiveScope == "" && disc.ResourceMetadata != nil && len(disc.ResourceMetadata.ScopesSupported) > 0 {
		effectiveScope = strings.Join(disc.ResourceMetadata.ScopesSupported, " ")
	}

	staticClientID := opts.ClientID
	if staticClientID == "" {
		staticClientID = srv.ClientID
	}
	if staticClientID == "" && hasExistingClient && existingClient.Static {
		staticClientID = existingClient.ClientID
	}

	var cl *StoredClient
	if staticClientID != "" {
		secret := opts.ClientSecret
		if secret == "" && hasExistingClient && existingClient.ClientID == staticClientID {
			secret = existingClient.ClientSecret
		}
		cl = &StoredClient{
			ClientID:     staticClientID,
			ClientSecret: secret,
			RedirectURIs: []string{redirectURI},
			Issuer:       disc.AuthorizationServerURL,
			Static:       true,
		}
		if err := store.SetJSON(clientAccount(serverName), cl); err != nil {
			return nil, err
		}
	} else if hasExistingClient && existingClient.ClientID != "" &&
		(existingClient.Issuer == "" || existingClient.Issuer == disc.AuthorizationServerURL) &&
		slices.Contains(existingClient.RedirectURIs, redirectURI) {
		cl = &existingClient
		if cl.Issuer == "" {
			cl.Issuer = disc.AuthorizationServerURL
			_ = store.SetJSON(clientAccount(serverName), cl)
		}
	} else {
		cl, err = registerDynamicClient(ctx, client, disc, redirectURI, srv.ClientName, effectiveScope)
		if err != nil {
			return nil, err
		}
		if err := store.SetJSON(clientAccount(serverName), cl); err != nil {
			return nil, err
		}
	}

	verifier, err := randomBase64URL(48)
	if err != nil {
		return nil, err
	}
	stateVal, err := randomBase64URL(24)
	if err != nil {
		return nil, err
	}

	type cbResult struct {
		code string
		err  error
	}
	resultCh := make(chan cbResult, 1)
	cbMux := http.NewServeMux()
	cbMux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if errCode := q.Get("error"); errCode != "" {
			desc := q.Get("error_description")
			msg := errCode
			if desc != "" {
				msg += ": " + desc
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, "<!doctype html><html><body><h2>Authentication failed</h2><p>%s</p></body></html>", html.EscapeString(msg))
			select {
			case resultCh <- cbResult{err: fmt.Errorf("OAuth authorization failed: %s", msg)}:
			default:
			}
			return
		}
		code := q.Get("code")
		if code == "" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "<!doctype html><html><body><h2>Missing authorization code</h2></body></html>")
			return
		}
		if q.Get("state") != stateVal {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "<!doctype html><html><body><h2>OAuth state mismatch</h2></body></html>")
			select {
			case resultCh <- cbResult{err: errors.New("OAuth state mismatch")}:
			default:
			}
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "<!doctype html><html><body><h2>Authentication complete</h2><p>You can close this tab and return to the terminal.</p></body></html>")
		select {
		case resultCh <- cbResult{code: code}:
		default:
		}
	})

	cbServer := &http.Server{Handler: cbMux}
	go func() { _ = cbServer.Serve(ln) }()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = cbServer.Shutdown(shutCtx)
	}()

	if disc.AuthServerMetadata == nil || disc.AuthServerMetadata.AuthorizationEndpoint == "" {
		return nil, fmt.Errorf("missing authorization_endpoint for %s", disc.AuthorizationServerURL)
	}
	authURL, err := url.Parse(disc.AuthServerMetadata.AuthorizationEndpoint)
	if err != nil {
		return nil, err
	}
	q := authURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", cl.ClientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("code_challenge", pkceS256Challenge(verifier))
	q.Set("code_challenge_method", "S256")
	q.Set("state", stateVal)
	if effectiveScope != "" {
		q.Set("scope", effectiveScope)
	}
	if res := resourceIndicator(srv.URL, disc.ResourceMetadata); res != "" {
		q.Set("resource", res)
	}
	authURL.RawQuery = q.Encode()

	fmt.Fprintf(os.Stderr, "\nAuthorize %q in your browser:\n%s\n\n", serverName, authURL.String())
	if !opts.NoOpen {
		_ = opts.OpenURL(authURL.String())
	}

	waitCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	var code string
	select {
	case res := <-resultCh:
		if res.err != nil {
			return nil, res.err
		}
		code = res.code
	case <-waitCtx.Done():
		return nil, fmt.Errorf("OAuth login timed out or canceled: %w", waitCtx.Err())
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("code_verifier", verifier)
	form.Set("redirect_uri", redirectURI)
	if res := resourceIndicator(srv.URL, disc.ResourceMetadata); res != "" {
		form.Set("resource", res)
	}

	tokens, err := postTokenEndpoint(ctx, client, disc, cl, form)
	if err != nil {
		return nil, err
	}
	if err := store.SetJSON(tokensAccount(serverName), tokens); err != nil {
		return nil, err
	}
	st := inspectAuthStatus(store, serverName)
	return &st, nil
}

type refreshFlight struct {
	done  chan struct{}
	token string
	err   error
}

type TokenManager struct {
	store  SecretStore
	client *http.Client

	mu       sync.Mutex
	cache    map[string]*StoredTokens
	inflight map[string]*refreshFlight
}

func newTokenManager(store SecretStore, client *http.Client) *TokenManager {
	return &TokenManager{
		store:    store,
		client:   client,
		cache:    map[string]*StoredTokens{},
		inflight: map[string]*refreshFlight{},
	}
}

func (m *TokenManager) Clear(serverName string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if serverName == "" {
		clear(m.cache)
		return
	}
	delete(m.cache, serverName)
}

func isExpiringSoon(tok *StoredTokens) bool {
	if tok == nil || tok.SavedAtUnix <= 0 || tok.ExpiresIn <= 0 {
		return false
	}
	exp := time.Unix(tok.SavedAtUnix+tok.ExpiresIn, 0)
	return time.Now().Add(proactiveRefreshMargin).After(exp)
}

func (m *TokenManager) loadTokensLocked(serverName string) (*StoredTokens, error) {
	if tok, ok := m.cache[serverName]; ok && tok != nil {
		return tok, nil
	}
	var tok StoredTokens
	found, err := m.store.GetJSON(tokensAccount(serverName), &tok)
	if err != nil {
		return nil, err
	}
	if !found || tok.AccessToken == "" {
		return nil, nil
	}
	m.cache[serverName] = &tok
	return &tok, nil
}

func (m *TokenManager) GetAccessToken(ctx context.Context, serverName string, srv ServerConfig) (string, error) {
	m.mu.Lock()
	tok, err := m.loadTokensLocked(serverName)
	m.mu.Unlock()
	if err != nil {
		return "", err
	}
	if tok == nil || tok.AccessToken == "" {
		return "", &LoginRequiredError{ServerName: serverName, Detail: "no stored tokens"}
	}
	if isExpiringSoon(tok) && tok.RefreshToken != "" {
		return m.RefreshAccessToken(ctx, serverName, srv, tok.AccessToken, "", "")
	}
	return tok.AccessToken, nil
}

func (m *TokenManager) RefreshAccessToken(ctx context.Context, serverName string, srv ServerConfig, prevAccessToken, resourceMetaURL, scope string) (string, error) {
	m.mu.Lock()
	latest, _ := m.loadTokensLocked(serverName)
	if prevAccessToken != "" && latest != nil && latest.AccessToken != "" && latest.AccessToken != prevAccessToken && !isExpiringSoon(latest) {
		tok := latest.AccessToken
		m.mu.Unlock()
		return tok, nil
	}
	if flight, ok := m.inflight[serverName]; ok {
		m.mu.Unlock()
		select {
		case <-flight.done:
			return flight.token, flight.err
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	flight := &refreshFlight{done: make(chan struct{})}
	m.inflight[serverName] = flight
	m.mu.Unlock()

	refreshCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	tok, err := m.doRefresh(refreshCtx, serverName, srv, resourceMetaURL, scope)
	cancel()

	m.mu.Lock()
	flight.token = tok
	flight.err = err
	close(flight.done)
	delete(m.inflight, serverName)
	m.mu.Unlock()

	return tok, err
}

func (m *TokenManager) doRefresh(ctx context.Context, serverName string, srv ServerConfig, resourceMetaURL, scope string) (string, error) {
	var storedTokens StoredTokens
	foundTok, err := m.store.GetJSON(tokensAccount(serverName), &storedTokens)
	if err != nil {
		return "", err
	}
	if !foundTok || storedTokens.RefreshToken == "" {
		m.Clear(serverName)
		if storedTokens.Static {
			return "", &LoginRequiredError{ServerName: serverName, Detail: "static token rejected; run mcp-authd set-token " + serverName}
		}
		return "", &LoginRequiredError{ServerName: serverName, Detail: "missing refresh token"}
	}

	var storedClient StoredClient
	foundCl, err := m.store.GetJSON(clientAccount(serverName), &storedClient)
	if err != nil {
		return "", err
	}
	if !foundCl || storedClient.ClientID == "" {
		m.Clear(serverName)
		return "", &LoginRequiredError{ServerName: serverName, Detail: "missing OAuth client registration"}
	}

	disc, _ := loadDiscoveryCache(serverName)
	if disc == nil || disc.AuthServerMetadata == nil || disc.AuthServerMetadata.TokenEndpoint == "" {
		disc, err = discoverOAuth(ctx, m.client, srv.URL, resourceMetaURL)
		if err != nil {
			return "", fmt.Errorf("discover OAuth for refresh: %w", err)
		}
		_ = saveDiscoveryCache(serverName, disc)
	}

	if storedTokens.Issuer != "" && storedTokens.Issuer != disc.AuthorizationServerURL {
		m.Clear(serverName)
		return "", &LoginRequiredError{ServerName: serverName, Detail: "issuer mismatch"}
	}

	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", storedTokens.RefreshToken)
	if scope != "" {
		form.Set("scope", scope)
	} else if srv.Scope != "" {
		form.Set("scope", srv.Scope)
	}
	if res := resourceIndicator(srv.URL, disc.ResourceMetadata); res != "" {
		form.Set("resource", res)
	}

	newTokens, err := postTokenEndpoint(ctx, m.client, disc, &storedClient, form)
	if err != nil {
		var tokErr *oauthTokenError
		if errors.As(err, &tokErr) && (tokErr.ErrCode == "invalid_grant" || tokErr.ErrCode == "invalid_client" || tokErr.ErrCode == "unauthorized_client") {
			_ = m.store.Delete(tokensAccount(serverName))
			if !storedClient.Static && (tokErr.ErrCode == "invalid_client" || tokErr.ErrCode == "unauthorized_client") {
				_ = m.store.Delete(clientAccount(serverName))
			}
			m.Clear(serverName)
			return "", &LoginRequiredError{ServerName: serverName, Detail: tokErr.ErrCode}
		}
		return "", err
	}

	// Preserve existing refresh_token if the auth server did not rotate it.
	if newTokens.RefreshToken == "" {
		newTokens.RefreshToken = storedTokens.RefreshToken
	}
	if newTokens.Scope == "" {
		newTokens.Scope = storedTokens.Scope
	}
	if err := m.store.SetJSON(tokensAccount(serverName), newTokens); err != nil {
		return "", err
	}

	m.mu.Lock()
	m.cache[serverName] = newTokens
	m.mu.Unlock()
	return newTokens.AccessToken, nil
}
