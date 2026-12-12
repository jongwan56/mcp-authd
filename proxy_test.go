package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type memSecretStore struct {
	mu   sync.Mutex
	data map[string][]byte
}

func newMemSecretStore() *memSecretStore {
	return &memSecretStore{data: map[string][]byte{}}
}

func (m *memSecretStore) Name() string { return "memory" }

func (m *memSecretStore) GetJSON(account string, dst any) (bool, error) {
	m.mu.Lock()
	raw, ok := m.data[account]
	m.mu.Unlock()
	if !ok {
		return false, nil
	}
	return true, json.Unmarshal(raw, dst)
}

func (m *memSecretStore) SetJSON(account string, val any) error {
	raw, err := json.Marshal(val)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.data[account] = raw
	m.mu.Unlock()
	return nil
}

func (m *memSecretStore) Delete(account string) error {
	m.mu.Lock()
	delete(m.data, account)
	m.mu.Unlock()
	return nil
}

func TestOAuthLoginAndConcurrentSingleflightRefresh(t *testing.T) {
	t.Setenv("MCP_AUTHD_CONFIG_DIR", t.TempDir())
	t.Setenv("MCP_AUTHD_STATE_DIR", t.TempDir())

	var validToken atomic.Value
	validToken.Store("tok-initial")
	var refreshCalls atomic.Int32
	var expectedChallenge atomic.Value

	var upstream *httptest.Server
	upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource/mcp":
			writeJSON(w, http.StatusOK, map[string]any{
				"resource":              upstream.URL + "/mcp",
				"authorization_servers": []string{upstream.URL},
				"scopes_supported":      []string{"read"},
			})
		case "/.well-known/oauth-authorization-server":
			writeJSON(w, http.StatusOK, map[string]any{
				"issuer":                                upstream.URL,
				"authorization_endpoint":                upstream.URL + "/authorize",
				"token_endpoint":                        upstream.URL + "/token",
				"registration_endpoint":                 upstream.URL + "/register",
				"response_types_supported":              []string{"code"},
				"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
				"code_challenge_methods_supported":      []string{"S256"},
				"token_endpoint_auth_methods_supported": []string{"none"},
			})
		case "/register":
			var req struct {
				RedirectURIs []string `json:"redirect_uris"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			writeJSON(w, http.StatusCreated, map[string]any{
				"client_id":     "dyn-client-1",
				"redirect_uris": req.RedirectURIs,
			})
		case "/authorize":
			q := r.URL.Query()
			expectedChallenge.Store(q.Get("code_challenge"))
			cb, _ := url.Parse(q.Get("redirect_uri"))
			cbQ := cb.Query()
			cbQ.Set("code", "auth-code-123")
			cbQ.Set("state", q.Get("state"))
			cb.RawQuery = cbQ.Encode()
			http.Redirect(w, r, cb.String(), http.StatusFound)
		case "/token":
			_ = r.ParseForm()
			switch r.Form.Get("grant_type") {
			case "authorization_code":
				if pkceS256Challenge(r.Form.Get("code_verifier")) != expectedChallenge.Load() {
					writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
					return
				}
				writeJSON(w, http.StatusOK, map[string]any{
					"access_token":  "tok-initial",
					"refresh_token": "rt-1",
					"token_type":    "Bearer",
					"expires_in":    3600,
					"scope":         "read",
				})
			case "refresh_token":
				refreshCalls.Add(1)
				time.Sleep(60 * time.Millisecond)
				writeJSON(w, http.StatusOK, map[string]any{
					"access_token":  "tok-rotated",
					"refresh_token": "rt-2",
					"token_type":    "Bearer",
					"expires_in":    3600,
					"scope":         "read",
				})
			}
		case "/mcp":
			want := "Bearer " + validToken.Load().(string)
			if r.Header.Get("Authorization") != want {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource/mcp"`, upstream.URL))
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			body, _ := io.ReadAll(r.Body)
			var req struct {
				ID     int    `json:"id"`
				Method string `json:"method"`
			}
			_ = json.Unmarshal(body, &req)
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Mcp-Session-Id", r.Header.Get("Mcp-Session-Id"))
			w.WriteHeader(http.StatusOK)
			fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"method\":%q,\"sid\":%q}}\n\n", req.ID, req.Method, r.Header.Get("Mcp-Session-Id"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	store := newMemSecretStore()
	srvCfg := ServerConfig{URL: upstream.URL + "/mcp", Scope: "read"}

	// 1. Full interactive OAuth 2.1 login (RFC 9728 + RFC 8414 + DCR + PKCE + state + token exchange)
	st, err := loginServer(context.Background(), store, upstream.Client(), "demo", srvCfg, LoginOptions{
		CallbackPort: 0,
		OpenURL: func(authURL string) error {
			go func() {
				resp, err := http.Get(authURL)
				if err == nil {
					_ = resp.Body.Close()
				}
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("loginServer failed: %v", err)
	}
	if !st.LoggedIn || !st.HasRefreshToken || !st.HasClientRegistration {
		t.Fatalf("unexpected auth status: %+v", st)
	}

	// 2. Rotate required upstream token so cached tok-initial triggers 401 on 3 concurrent requests
	validToken.Store("tok-rotated")

	cfg := &Config{Host: "127.0.0.1", Port: 18100, Servers: map[string]ServerConfig{"demo": srvCfg}}
	proxy := newProxyServer(cfg, store, "")
	proxySrv := httptest.NewServer(proxy)
	defer proxySrv.Close()

	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for i := 1; i <= 3; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			payload := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"ping_%d"}`, id, id)
			req, _ := http.NewRequest(http.MethodPost, proxySrv.URL+"/demo", strings.NewReader(payload))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Mcp-Session-Id", fmt.Sprintf("agent-%d", id))
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				errs <- err
				return
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK {
				errs <- fmt.Errorf("agent-%d status=%d body=%s", id, resp.StatusCode, string(body))
				return
			}
			wantSid := fmt.Sprintf("agent-%d", id)
			if resp.Header.Get("Mcp-Session-Id") != wantSid || !strings.Contains(string(body), fmt.Sprintf(`"ping_%d"`, id)) {
				errs <- fmt.Errorf("agent-%d unexpected response sid=%q body=%s", id, resp.Header.Get("Mcp-Session-Id"), string(body))
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	if got := refreshCalls.Load(); got != 1 {
		t.Fatalf("expected singleflight refreshCalls=1, got %d", got)
	}
}

func TestDCRRespectsGrantTypesSupported(t *testing.T) {
	t.Setenv("MCP_AUTHD_CONFIG_DIR", t.TempDir())
	t.Setenv("MCP_AUTHD_STATE_DIR", t.TempDir())

	var gotGrantTypes []string
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource/mcp":
			writeJSON(w, http.StatusOK, map[string]any{
				"resource":              srv.URL + "/mcp",
				"authorization_servers": []string{srv.URL},
			})
		case "/.well-known/oauth-authorization-server":
			writeJSON(w, http.StatusOK, map[string]any{
				"issuer":                                srv.URL,
				"authorization_endpoint":                srv.URL + "/authorize",
				"token_endpoint":                        srv.URL + "/token",
				"registration_endpoint":                 srv.URL + "/register",
				"response_types_supported":              []string{"code"},
				"grant_types_supported":                 []string{"authorization_code"},
				"code_challenge_methods_supported":      []string{"S256"},
				"token_endpoint_auth_methods_supported": []string{"none"},
			})
		case "/register":
			var req struct {
				GrantTypes   []string `json:"grant_types"`
				RedirectURIs []string `json:"redirect_uris"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			gotGrantTypes = req.GrantTypes
			if len(req.GrantTypes) != 1 || req.GrantTypes[0] != "authorization_code" {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_client_metadata"})
				return
			}
			writeJSON(w, http.StatusCreated, map[string]any{
				"client_id":     "authcode-only-client",
				"redirect_uris": req.RedirectURIs,
			})
		case "/authorize":
			q := r.URL.Query()
			cb, _ := url.Parse(q.Get("redirect_uri"))
			cbQ := cb.Query()
			cbQ.Set("code", "c1")
			cbQ.Set("state", q.Get("state"))
			cb.RawQuery = cbQ.Encode()
			http.Redirect(w, r, cb.String(), http.StatusFound)
		case "/token":
			writeJSON(w, http.StatusOK, map[string]any{
				"access_token": "tok-authcode-only",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	store := newMemSecretStore()
	st, err := loginServer(context.Background(), store, srv.Client(), "authcode", ServerConfig{URL: srv.URL + "/mcp"}, LoginOptions{
		CallbackPort: 0,
		OpenURL: func(authURL string) error {
			go func() {
				resp, err := http.Get(authURL)
				if err == nil {
					_ = resp.Body.Close()
				}
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("loginServer failed: %v (sent grant_types=%v)", err, gotGrantTypes)
	}
	if !st.LoggedIn || st.AuthMode != "oauth-dcr" {
		t.Fatalf("unexpected auth status: %+v", st)
	}
}

func TestStaticOAuthClientSkipsDCR(t *testing.T) {
	t.Setenv("MCP_AUTHD_CONFIG_DIR", t.TempDir())
	t.Setenv("MCP_AUTHD_STATE_DIR", t.TempDir())

	var registerCalls atomic.Int32
	var gotBasicUser, gotBasicPass string
	var gotRedirectURI string

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource/mcp":
			writeJSON(w, http.StatusOK, map[string]any{
				"resource":              srv.URL + "/mcp",
				"authorization_servers": []string{srv.URL},
			})
		case "/.well-known/oauth-authorization-server":
			writeJSON(w, http.StatusOK, map[string]any{
				"issuer":                                srv.URL,
				"authorization_endpoint":                srv.URL + "/authorize",
				"token_endpoint":                        srv.URL + "/token",
				"registration_endpoint":                 srv.URL + "/register",
				"response_types_supported":              []string{"code"},
				"grant_types_supported":                 []string{"authorization_code"},
				"token_endpoint_auth_methods_supported": []string{"client_secret_basic"},
			})
		case "/register":
			registerCalls.Add(1)
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_client_metadata"})
		case "/authorize":
			q := r.URL.Query()
			gotRedirectURI = q.Get("redirect_uri")
			cb, _ := url.Parse(gotRedirectURI)
			cbQ := cb.Query()
			cbQ.Set("code", "static-code")
			cbQ.Set("state", q.Get("state"))
			cb.RawQuery = cbQ.Encode()
			http.Redirect(w, r, cb.String(), http.StatusFound)
		case "/token":
			gotBasicUser, gotBasicPass, _ = r.BasicAuth()
			writeJSON(w, http.StatusOK, map[string]any{
				"access_token": "tok-static-app",
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	store := newMemSecretStore()
	srvCfg := ServerConfig{URL: srv.URL + "/mcp", ClientID: "app-id-42", CallbackHost: "localhost"}
	if err := saveStaticClient(store, "staticapp", "app-id-42", "app-secret-99"); err != nil {
		t.Fatal(err)
	}
	st, err := loginServer(context.Background(), store, srv.Client(), "staticapp", srvCfg, LoginOptions{
		CallbackPort: 0,
		OpenURL: func(authURL string) error {
			go func() {
				resp, err := http.Get(authURL)
				if err == nil {
					_ = resp.Body.Close()
				}
			}()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("static OAuth login failed: %v", err)
	}
	if registerCalls.Load() != 0 {
		t.Fatalf("expected 0 DCR calls for static client, got %d", registerCalls.Load())
	}
	if gotBasicUser != "app-id-42" || gotBasicPass != "app-secret-99" {
		t.Fatalf("unexpected basic auth: user=%q pass=%q", gotBasicUser, gotBasicPass)
	}
	if !strings.HasPrefix(gotRedirectURI, "http://localhost:") {
		t.Fatalf("expected localhost redirect URI, got %q", gotRedirectURI)
	}
	if !st.LoggedIn || st.AuthMode != "oauth-static" {
		t.Fatalf("unexpected auth status: %+v", st)
	}
}

func TestStaticBearerTokenProxy(t *testing.T) {
	t.Setenv("MCP_AUTHD_CONFIG_DIR", t.TempDir())
	t.Setenv("MCP_AUTHD_STATE_DIR", t.TempDir())

	var accepted atomic.Value
	accepted.Store("pat-secret-1")

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+accepted.Load().(string) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{"ok": true}})
	}))
	defer upstream.Close()

	store := newMemSecretStore()
	st, err := setStaticToken(store, "patmcp", "pat-secret-1", 0)
	if err != nil {
		t.Fatal(err)
	}
	if !st.LoggedIn || st.AuthMode != "static-token" {
		t.Fatalf("unexpected status: %+v", st)
	}

	cfg := &Config{Host: "127.0.0.1", Port: 18100, Servers: map[string]ServerConfig{"patmcp": {URL: upstream.URL}}}
	proxySrv := httptest.NewServer(newProxyServer(cfg, store, ""))
	defer proxySrv.Close()

	resp, err := http.Post(proxySrv.URL+"/patmcp", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK with static token, got %d", resp.StatusCode)
	}

	// Revoke token upstream -> expect clean 401 with set-token hint
	accepted.Store("pat-secret-2")
	resp2, err := http.Post(proxySrv.URL+"/patmcp", "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"ping"}`))
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized || !strings.Contains(string(body2), "set-token") {
		t.Fatalf("expected 401 with set-token hint, got %d body=%s", resp2.StatusCode, string(body2))
	}
}

func TestLocalSecurityChecks(t *testing.T) {
	t.Setenv("MCP_AUTHD_CONFIG_DIR", t.TempDir())
	t.Setenv("MCP_AUTHD_STATE_DIR", t.TempDir())

	var seenLocalHeader atomic.Value
	seenLocalHeader.Store("")

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenLocalHeader.Store(r.Header.Get(localTokenHeader))
		if r.Header.Get("Authorization") != "Bearer upstream-secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{"ok": true}})
	}))
	defer upstream.Close()

	store := newMemSecretStore()
	if _, err := setStaticToken(store, "demo", "upstream-secret", 0); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Host: "127.0.0.1", Port: 18100, Servers: map[string]ServerConfig{"demo": {URL: upstream.URL}}}
	proxy := newProxyServer(cfg, store, "local-secret-xyz")

	// 1. Browser Origin header must be rejected with 403
	reqOrigin := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:18100/demo", strings.NewReader(`{}`))
	reqOrigin.Header.Set("Origin", "https://evil.example")
	reqOrigin.Header.Set(localTokenHeader, "local-secret-xyz")
	recOrigin := httptest.NewRecorder()
	proxy.ServeHTTP(recOrigin, reqOrigin)
	if recOrigin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Origin header, got %d", recOrigin.Code)
	}

	// 2. Non-loopback Host header (DNS rebinding) must be rejected with 403
	reqRebind := httptest.NewRequest(http.MethodPost, "http://evil.example:18100/demo", strings.NewReader(`{}`))
	reqRebind.Header.Set(localTokenHeader, "local-secret-xyz")
	recRebind := httptest.NewRecorder()
	proxy.ServeHTTP(recRebind, reqRebind)
	if recRebind.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-loopback Host, got %d", recRebind.Code)
	}

	// 3. Missing or wrong local token must be rejected with 401
	reqNoTok := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:18100/_health", nil)
	recNoTok := httptest.NewRecorder()
	proxy.ServeHTTP(recNoTok, reqNoTok)
	if recNoTok.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without local token, got %d", recNoTok.Code)
	}

	// 4. Valid X-MCP-Authd-Token succeeds and is stripped before forwarding upstream
	reqValid := httptest.NewRequest(http.MethodPost, "http://localhost:18100/demo", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	reqValid.Header.Set(localTokenHeader, "local-secret-xyz")
	recValid := httptest.NewRecorder()
	proxy.ServeHTTP(recValid, reqValid)
	if recValid.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid X-MCP-Authd-Token, got %d body=%s", recValid.Code, recValid.Body.String())
	}
	if seenLocalHeader.Load().(string) != "" {
		t.Fatalf("expected %s to be stripped upstream, got %q", localTokenHeader, seenLocalHeader.Load())
	}

	// 5. Valid Authorization: Bearer <local-token> also succeeds and is replaced by upstream token
	reqBearer := httptest.NewRequest(http.MethodPost, "http://[::1]:18100/demo", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	reqBearer.Header.Set("Authorization", "Bearer local-secret-xyz")
	recBearer := httptest.NewRecorder()
	proxy.ServeHTTP(recBearer, reqBearer)
	if recBearer.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid Bearer local token, got %d body=%s", recBearer.Code, recBearer.Body.String())
	}
}

func TestFileSecretStorePermissionsAndCRUD(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secrets")
	store := &FileSecretStore{Dir: dir}

	type sample struct {
		Token string `json:"token"`
	}
	var got sample
	ok, err := store.GetJSON("linear:tokens", &got)
	if err != nil || ok {
		t.Fatalf("expected missing entry, ok=%v err=%v", ok, err)
	}

	if err := store.SetJSON("linear:tokens", sample{Token: "abc-123"}); err != nil {
		t.Fatalf("SetJSON failed: %v", err)
	}
	p := filepath.Join(dir, "linear__tokens.json")
	info, err := os.Stat(p)
	if err != nil {
		t.Fatalf("stat secret file: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", info.Mode().Perm())
	}

	ok, err = store.GetJSON("linear:tokens", &got)
	if err != nil || !ok || got.Token != "abc-123" {
		t.Fatalf("unexpected GetJSON result: ok=%v got=%+v err=%v", ok, got, err)
	}

	if err := store.Delete("linear:tokens"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	ok, err = store.GetJSON("linear:tokens", &got)
	if err != nil || ok {
		t.Fatalf("expected deleted entry, ok=%v err=%v", ok, err)
	}
}
