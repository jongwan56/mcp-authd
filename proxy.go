package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	maxRequestBodyBytes = 64 << 20
	localTokenHeader    = "X-MCP-Authd-Token"
)

var hopByHopHeaders = map[string]struct{}{
	"connection":          {},
	"keep-alive":          {},
	"proxy-authenticate":  {},
	"proxy-authorization": {},
	"te":                  {},
	"trailers":            {},
	"transfer-encoding":   {},
	"upgrade":             {},
	"host":                {},
	"content-length":      {},
}

type ProxyServer struct {
	host       string
	port       int
	localToken string
	store      SecretStore
	httpClient *http.Client
	tokens     *TokenManager

	cfgMu  sync.RWMutex
	config *Config
}

func newProxyServer(cfg *Config, store SecretStore, localToken string) *ProxyServer {
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	httpClient := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &ProxyServer{
		host:       cfg.Host,
		port:       cfg.Port,
		localToken: localToken,
		store:      store,
		httpClient: httpClient,
		tokens:     newTokenManager(store, httpClient),
		config:     cfg,
	}
}

func (p *ProxyServer) getConfig() *Config {
	p.cfgMu.RLock()
	defer p.cfgMu.RUnlock()
	return p.config
}

func (p *ProxyServer) reloadConfig(targetServer string) ([]string, error) {
	cfg, err := loadConfig()
	if err != nil {
		return nil, err
	}
	p.cfgMu.Lock()
	p.config = cfg
	p.cfgMu.Unlock()
	p.tokens.Clear(targetServer)

	names := make([]string, 0, len(cfg.Servers))
	for k := range cfg.Servers {
		names = append(names, k)
	}
	return names, nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	data, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func buildUpstreamURL(baseRaw, subPath, rawQuery string) (*url.URL, error) {
	u, err := url.Parse(baseRaw)
	if err != nil {
		return nil, err
	}
	if subPath != "" && subPath != "/" {
		u.Path = strings.TrimRight(u.Path, "/") + subPath
	}
	if rawQuery != "" {
		if u.RawQuery != "" {
			u.RawQuery += "&" + rawQuery
		} else {
			u.RawQuery = rawQuery
		}
	}
	return u, nil
}

func copyForwardHeaders(dst, src http.Header, accessToken string) {
	connTokens := map[string]struct{}{}
	for _, h := range src.Values("Connection") {
		for _, tok := range strings.Split(h, ",") {
			if t := strings.ToLower(strings.TrimSpace(tok)); t != "" {
				connTokens[t] = struct{}{}
			}
		}
	}
	for k, vals := range src {
		lower := strings.ToLower(k)
		if lower == "authorization" || lower == strings.ToLower(localTokenHeader) {
			continue
		}
		if _, skip := hopByHopHeaders[lower]; skip {
			continue
		}
		if _, skip := connTokens[lower]; skip {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
	dst.Set("Authorization", "Bearer "+accessToken)
}

func copyResponseHeaders(dst, src http.Header) {
	connTokens := map[string]struct{}{}
	for _, h := range src.Values("Connection") {
		for _, tok := range strings.Split(h, ",") {
			if t := strings.ToLower(strings.TrimSpace(tok)); t != "" {
				connTokens[t] = struct{}{}
			}
		}
	}
	for k, vals := range src {
		lower := strings.ToLower(k)
		if _, skip := hopByHopHeaders[lower]; skip {
			continue
		}
		if _, skip := connTokens[lower]; skip {
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func streamResponse(w http.ResponseWriter, upstream *http.Response) {
	defer upstream.Body.Close()
	copyResponseHeaders(w.Header(), upstream.Header)
	w.WriteHeader(upstream.StatusCode)
	flusher, canFlush := w.(http.Flusher)
	if canFlush {
		flusher.Flush()
	}

	buf := make([]byte, 32*1024)
	for {
		n, err := upstream.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if canFlush {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

func isAllowedRequestHost(rawHost string) bool {
	if rawHost == "" {
		return false
	}
	host := rawHost
	if h, _, err := net.SplitHostPort(rawHost); err == nil {
		host = h
	} else {
		host = strings.TrimSuffix(strings.TrimPrefix(rawHost, "["), "]")
	}
	return isLoopbackHost(strings.ToLower(strings.TrimSpace(host)))
}

func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func (p *ProxyServer) checkLocalSecurity(w http.ResponseWriter, r *http.Request) bool {
	// Block browser-originated requests (CSRF / cross-origin fetch from web pages).
	if strings.TrimSpace(r.Header.Get("Origin")) != "" {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error": "browser Origin header is not allowed by mcp-authd",
		})
		return false
	}
	// Block DNS rebinding attacks by requiring a loopback Host header.
	if !isAllowedRequestHost(r.Host) {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error": fmt.Sprintf("non-loopback Host header %q is not allowed", r.Host),
		})
		return false
	}
	// Optional local daemon token authentication.
	if p.localToken != "" {
		provided := strings.TrimSpace(r.Header.Get(localTokenHeader))
		if provided == "" {
			if auth := strings.TrimSpace(r.Header.Get("Authorization")); len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
				provided = strings.TrimSpace(auth[7:])
			}
		}
		if !constantTimeEqual(provided, p.localToken) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{
				"error": "valid local authentication token required",
			})
			return false
		}
	}
	return true
}

func (p *ProxyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !p.checkLocalSecurity(w, r) {
		return
	}

	if r.URL.Path == "/_health" && r.Method == http.MethodGet {
		cfg := p.getConfig()
		servers := make(map[string]any, len(cfg.Servers))
		for name, entry := range cfg.Servers {
			st := inspectAuthStatus(p.store, name)
			servers[name] = map[string]any{
				"url":                   entry.URL,
				"proxyUrl":              fmt.Sprintf("http://%s:%d/%s", p.host, p.port, name),
				"authMode":              st.AuthMode,
				"loggedIn":              st.LoggedIn,
				"hasRefreshToken":       st.HasRefreshToken,
				"hasClientRegistration": st.HasClientRegistration,
				"scope":                 st.Scope,
				"issuer":                st.Issuer,
				"savedAt":               st.SavedAt,
				"expiresAt":             st.ExpiresAt,
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":          true,
			"version":     appVersion,
			"pid":         os.Getpid(),
			"host":        p.host,
			"port":        p.port,
			"secretStore": p.store.Name(),
			"localAuth":   p.localToken != "",
			"servers":     servers,
		})
		return
	}

	if r.URL.Path == "/_reload" && r.Method == http.MethodPost {
		target := r.URL.Query().Get("server")
		names, err := p.reloadConfig(target)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		reloaded := target
		if reloaded == "" {
			reloaded = "all"
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "reloaded": reloaded, "servers": names})
		return
	}

	trimmed := strings.TrimPrefix(r.URL.Path, "/")
	if trimmed == "" {
		cfg := p.getConfig()
		names := make([]string, 0, len(cfg.Servers))
		for k := range cfg.Servers {
			names = append(names, k)
		}
		writeJSON(w, http.StatusNotFound, map[string]any{
			"error":   "Unknown route. Use /<server-name> or /_health.",
			"servers": names,
		})
		return
	}

	serverName, subPath, hasSub := strings.Cut(trimmed, "/")
	if hasSub {
		subPath = "/" + subPath
	}

	cfg := p.getConfig()
	srv, ok := cfg.Servers[serverName]
	if !ok {
		names := make([]string, 0, len(cfg.Servers))
		for k := range cfg.Servers {
			names = append(names, k)
		}
		writeJSON(w, http.StatusNotFound, map[string]any{
			"error":   fmt.Sprintf("Unknown MCP server %q.", serverName),
			"servers": names,
		})
		return
	}

	var bodyBytes []byte
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Body != nil {
		limited := io.LimitReader(r.Body, maxRequestBodyBytes+1)
		data, err := io.ReadAll(limited)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if len(data) > maxRequestBodyBytes {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": "request body too large"})
			return
		}
		bodyBytes = data
	}

	upstreamURL, err := buildUpstreamURL(srv.URL, subPath, r.URL.RawQuery)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}

	doRequest := func(ctx context.Context, accessToken string) (*http.Response, error) {
		var bodyReader io.Reader
		if len(bodyBytes) > 0 {
			bodyReader = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequestWithContext(ctx, r.Method, upstreamURL.String(), bodyReader)
		if err != nil {
			return nil, err
		}
		copyForwardHeaders(req.Header, r.Header, accessToken)
		if len(bodyBytes) > 0 {
			req.ContentLength = int64(len(bodyBytes))
		}
		return p.httpClient.Do(req)
	}

	accessToken, err := p.tokens.GetAccessToken(r.Context(), serverName, srv)
	if err != nil {
		p.writeProxyError(w, serverName, err)
		return
	}

	upstreamResp, err := doRequest(r.Context(), accessToken)
	if err != nil {
		if r.Context().Err() != nil {
			return
		}
		p.writeProxyError(w, serverName, err)
		return
	}

	if upstreamResp.StatusCode == http.StatusUnauthorized {
		www := parseWWWAuthenticate(upstreamResp.Header.Get("WWW-Authenticate"))
		_, _ = io.Copy(io.Discard, io.LimitReader(upstreamResp.Body, 4096))
		_ = upstreamResp.Body.Close()

		accessToken, err = p.tokens.RefreshAccessToken(r.Context(), serverName, srv, accessToken, www.ResourceMetadataURL, www.Scope)
		if err != nil {
			p.writeProxyError(w, serverName, err)
			return
		}
		upstreamResp, err = doRequest(r.Context(), accessToken)
		if err != nil {
			if r.Context().Err() != nil {
				return
			}
			p.writeProxyError(w, serverName, err)
			return
		}
	}

	streamResponse(w, upstreamResp)
}

func (p *ProxyServer) writeProxyError(w http.ResponseWriter, serverName string, err error) {
	var loginErr *LoginRequiredError
	if errors.As(err, &loginErr) {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"jsonrpc": "2.0",
			"error": map[string]any{
				"code":    -32001,
				"message": loginErr.Error(),
			},
		})
		return
	}
	fmt.Fprintf(os.Stderr, "[mcp-authd] %s error: %v\n", serverName, err)
	writeJSON(w, http.StatusBadGateway, map[string]any{
		"jsonrpc": "2.0",
		"error": map[string]any{
			"code":    -32000,
			"message": fmt.Sprintf("Upstream error for %q: %v", serverName, err),
		},
	})
}

func isLoopbackHost(host string) bool {
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
