package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

func readSecretFromStdinOrTTY(prompt string) (string, error) {
	fi, err := os.Stdin.Stat()
	if err == nil && (fi.Mode()&os.ModeCharDevice) != 0 {
		// POSIX sh + stty works across macOS and Linux without external Go packages.
		script := `printf "%s" "$1" >&2; stty -echo < /dev/tty; IFS= read -r val < /dev/tty; stty echo < /dev/tty; printf "\n" >&2; printf "%s" "$val"`
		cmd := exec.Command("/bin/sh", "-c", script, "_", prompt)
		cmd.Stdin = os.Stdin
		cmd.Stderr = os.Stderr
		out, err := cmd.Output()
		if err != nil {
			return "", fmt.Errorf("read secret from tty: %w", err)
		}
		return strings.TrimSpace(string(out)), nil
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

func usage() {
	fmt.Fprintf(os.Stdout, `mcp-authd %s - Local OAuth 2.1 & Bearer token daemon for remote Streamable HTTP MCP servers

Usage:
  mcp-authd add <name> <url> [--scope <scope>] [--client-id <id>] [--client-secret-stdin] [--client-name <name>] [--callback-host 127.0.0.1|localhost] [--callback-port <port>]
  mcp-authd remove <name> [--logout]
  mcp-authd login <name> [--scope <scope>] [--client-id <id>] [--client-secret-stdin] [--callback-host 127.0.0.1|localhost] [--callback-port <port>] [--no-open] [--force]
  mcp-authd set-token <name> [--expires-in <seconds>]   (reads Bearer token from stdin or hidden prompt)
  mcp-authd logout <name>
  mcp-authd status
  mcp-authd serve [--host 127.0.0.1] [--port 18100] [--local-token <token> | --local-token-stdin]
  mcp-authd install-service [--host 127.0.0.1] [--port 18100]
  mcp-authd uninstall-service
  mcp-authd version

Environment:
  MCP_AUTHD_CONFIG_DIR        Config directory (default: ~/.config/mcp-authd)
  MCP_AUTHD_STATE_DIR         State/cache directory (default: ~/.local/state/mcp-authd)
  MCP_AUTHD_STORE             Secret store backend: auto | keychain | secret-tool | file
  MCP_AUTHD_KEYCHAIN_SERVICE  Keychain / Secret Service name (default: mcp-authd)
  MCP_AUTHD_LOCAL_TOKEN       Optional shared token required by serve/status/reload

Config: %s
`, appVersion, configPath())
}

func printJSON(v any) {
	data, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(data))
}

func applyLocalToken(req *http.Request) {
	if tok := strings.TrimSpace(os.Getenv("MCP_AUTHD_LOCAL_TOKEN")); tok != "" {
		req.Header.Set(localTokenHeader, tok)
	}
}

func notifyReload(cfg *Config, serverName string) {
	u := url.URL{
		Scheme: "http",
		Host:   fmt.Sprintf("%s:%d", cfg.Host, cfg.Port),
		Path:   "/_reload",
	}
	if serverName != "" {
		q := u.Query()
		q.Set("server", serverName)
		u.RawQuery = q.Encode()
	}
	req, err := http.NewRequest(http.MethodPost, u.String(), nil)
	if err != nil {
		return
	}
	applyLocalToken(req)
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Do(req)
	if err == nil && resp != nil {
		_ = resp.Body.Close()
	}
}

func reorderFlags(args []string, boolFlags map[string]bool) []string {
	var flags, positionals []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if len(a) > 1 && a[0] == '-' {
			flags = append(flags, a)
			name := a
			for len(name) > 0 && name[0] == '-' {
				name = name[1:]
			}
			if !boolFlags[name] && !containsEq(name) && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			positionals = append(positionals, a)
		}
	}
	return append(flags, positionals...)
}

func containsEq(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '=' {
			return true
		}
	}
	return false
}

func run(args []string) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		usage()
		return nil
	}
	cmd := args[0]
	rest := args[1:]

	if cmd == "version" || cmd == "-v" || cmd == "--version" {
		fmt.Println(appVersion)
		return nil
	}

	store, err := newDefaultSecretStore()
	if err != nil {
		return err
	}

	switch cmd {
	case "add":
		fs := flag.NewFlagSet("add", flag.ContinueOnError)
		scope := fs.String("scope", "", "OAuth scope")
		clientID := fs.String("client-id", "", "pre-registered static OAuth client_id (skips DCR)")
		clientSecretStdin := fs.Bool("client-secret-stdin", false, "read optional static OAuth client_secret from stdin/tty into secret store")
		clientName := fs.String("client-name", "", "OAuth client name for DCR")
		cbHost := fs.String("callback-host", "", "loopback OAuth callback host (127.0.0.1 or localhost)")
		cbPort := fs.Int("callback-port", 0, "OAuth callback port")
		if err := fs.Parse(reorderFlags(rest, map[string]bool{"client-secret-stdin": true})); err != nil {
			return err
		}
		if fs.NArg() != 2 {
			return errors.New("usage: mcp-authd add <name> <url> [--scope <scope>] [--client-id <id>] [--client-secret-stdin]")
		}
		name, rawURL := fs.Arg(0), fs.Arg(1)
		if err := validateServerName(name); err != nil {
			return err
		}
		cleanURL, err := validateServerURL(rawURL)
		if err != nil {
			return err
		}
		cleanCBHost, err := validateCallbackHost(*cbHost)
		if err != nil {
			return err
		}
		if *clientSecretStdin && *clientID == "" {
			return errors.New("--client-secret-stdin requires --client-id")
		}
		cfg, err := loadConfig()
		if err != nil {
			return err
		}
		cfg.Servers[name] = ServerConfig{
			URL:          cleanURL,
			Scope:        *scope,
			ClientID:     *clientID,
			ClientName:   *clientName,
			CallbackHost: cleanCBHost,
			CallbackPort: *cbPort,
		}
		if err := saveConfig(cfg); err != nil {
			return err
		}
		if *clientID != "" {
			var secret string
			if *clientSecretStdin {
				secret, err = readSecretFromStdinOrTTY("OAuth client secret: ")
				if err != nil {
					return err
				}
			}
			if err := saveStaticClient(store, name, *clientID, secret); err != nil {
				return err
			}
		}
		notifyReload(cfg, name)
		out := map[string]any{
			"ok":       true,
			"name":     name,
			"proxyUrl": fmt.Sprintf("http://%s:%d/%s", cfg.Host, cfg.Port, name),
			"url":      cleanURL,
			"scope":    *scope,
		}
		if *clientID != "" {
			out["clientId"] = *clientID
		}
		if cleanCBHost != "" {
			out["callbackHost"] = cleanCBHost
		}
		printJSON(out)
		return nil

	case "remove":
		fs := flag.NewFlagSet("remove", flag.ContinueOnError)
		logout := fs.Bool("logout", false, "also delete stored credentials")
		if err := fs.Parse(reorderFlags(rest, map[string]bool{"logout": true})); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return errors.New("usage: mcp-authd remove <name> [--logout]")
		}
		name := fs.Arg(0)
		if err := validateServerName(name); err != nil {
			return err
		}
		cfg, err := loadConfig()
		if err != nil {
			return err
		}
		if _, ok := cfg.Servers[name]; !ok {
			return fmt.Errorf("server %q is not configured", name)
		}
		delete(cfg.Servers, name)
		if err := saveConfig(cfg); err != nil {
			return err
		}
		if *logout {
			if err := clearServerCredentials(store, name); err != nil {
				return err
			}
		}
		notifyReload(cfg, name)
		printJSON(map[string]any{"ok": true, "removed": name, "loggedOut": *logout})
		return nil

	case "login":
		fs := flag.NewFlagSet("login", flag.ContinueOnError)
		scope := fs.String("scope", "", "override OAuth scope")
		clientID := fs.String("client-id", "", "pre-registered static OAuth client_id (skips DCR)")
		clientSecretStdin := fs.Bool("client-secret-stdin", false, "read optional static OAuth client_secret from stdin/tty into secret store")
		cbHost := fs.String("callback-host", "", "override loopback OAuth callback host (127.0.0.1 or localhost)")
		cbPort := fs.Int("callback-port", 0, "override OAuth callback port")
		noOpen := fs.Bool("no-open", false, "do not auto-open browser")
		force := fs.Bool("force", false, "force fresh login")
		if err := fs.Parse(reorderFlags(rest, map[string]bool{"no-open": true, "force": true, "client-secret-stdin": true})); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return errors.New("usage: mcp-authd login <name> [--scope <scope>] [--client-id <id>] [--no-open] [--force]")
		}
		name := fs.Arg(0)
		if err := validateServerName(name); err != nil {
			return err
		}
		cleanCBHost, err := validateCallbackHost(*cbHost)
		if err != nil {
			return err
		}
		cfg, err := loadConfig()
		if err != nil {
			return err
		}
		srv, ok := cfg.Servers[name]
		if !ok {
			return fmt.Errorf("server %q is not configured; run: mcp-authd add %s <url>", name, name)
		}
		var clientSecret string
		if *clientSecretStdin {
			clientSecret, err = readSecretFromStdinOrTTY("OAuth client secret: ")
			if err != nil {
				return err
			}
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		httpClient := &http.Client{Timeout: 30 * time.Second}
		st, err := loginServer(ctx, store, httpClient, name, srv, LoginOptions{
			Scope:        *scope,
			ClientID:     *clientID,
			ClientSecret: clientSecret,
			CallbackHost: cleanCBHost,
			CallbackPort: *cbPort,
			NoOpen:       *noOpen,
			Force:        *force,
		})
		if err != nil {
			return err
		}
		notifyReload(cfg, name)
		printJSON(map[string]any{
			"ok":                    true,
			"name":                  name,
			"proxyUrl":              fmt.Sprintf("http://%s:%d/%s", cfg.Host, cfg.Port, name),
			"secretStore":           store.Name(),
			"authMode":              st.AuthMode,
			"loggedIn":              st.LoggedIn,
			"hasRefreshToken":       st.HasRefreshToken,
			"hasClientRegistration": st.HasClientRegistration,
			"scope":                 st.Scope,
			"issuer":                st.Issuer,
			"savedAt":               st.SavedAt,
			"expiresAt":             st.ExpiresAt,
		})
		return nil

	case "set-token":
		fs := flag.NewFlagSet("set-token", flag.ContinueOnError)
		expiresIn := fs.Int64("expires-in", 0, "optional token lifetime in seconds")
		if err := fs.Parse(reorderFlags(rest, map[string]bool{})); err != nil {
			return err
		}
		if fs.NArg() != 1 {
			return errors.New("usage: mcp-authd set-token <name> [--expires-in <seconds>]")
		}
		name := fs.Arg(0)
		if err := validateServerName(name); err != nil {
			return err
		}
		cfg, err := loadConfig()
		if err != nil {
			return err
		}
		if _, ok := cfg.Servers[name]; !ok {
			return fmt.Errorf("server %q is not configured; run: mcp-authd add %s <url>", name, name)
		}
		token, err := readSecretFromStdinOrTTY(fmt.Sprintf("Bearer token for %s: ", name))
		if err != nil {
			return err
		}
		st, err := setStaticToken(store, name, token, *expiresIn)
		if err != nil {
			return err
		}
		notifyReload(cfg, name)
		printJSON(map[string]any{
			"ok":          true,
			"name":        name,
			"proxyUrl":    fmt.Sprintf("http://%s:%d/%s", cfg.Host, cfg.Port, name),
			"secretStore": store.Name(),
			"authMode":    st.AuthMode,
			"loggedIn":    st.LoggedIn,
			"savedAt":     st.SavedAt,
			"expiresAt":   st.ExpiresAt,
		})
		return nil

	case "logout":
		if len(rest) != 1 {
			return errors.New("usage: mcp-authd logout <name>")
		}
		name := rest[0]
		if err := validateServerName(name); err != nil {
			return err
		}
		if err := clearServerCredentials(store, name); err != nil {
			return err
		}
		if cfg, err := loadConfig(); err == nil {
			notifyReload(cfg, name)
		}
		printJSON(map[string]any{"ok": true, "loggedOut": name})
		return nil

	case "status":
		cfg, err := loadConfig()
		if err != nil {
			return err
		}
		daemon := map[string]any{"running": false}
		client := &http.Client{Timeout: 2 * time.Second}
		if req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://%s:%d/_health", cfg.Host, cfg.Port), nil); err == nil {
			applyLocalToken(req)
			if resp, err := client.Do(req); err == nil {
				defer resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					var h struct {
						Version   string `json:"version"`
						PID       int    `json:"pid"`
						Host      string `json:"host"`
						Port      int    `json:"port"`
						LocalAuth bool   `json:"localAuth"`
					}
					if json.NewDecoder(resp.Body).Decode(&h) == nil {
						daemon = map[string]any{
							"running":   true,
							"version":   h.Version,
							"pid":       h.PID,
							"host":      h.Host,
							"port":      h.Port,
							"localAuth": h.LocalAuth,
						}
					}
				}
			}
		}
		servers := make(map[string]any, len(cfg.Servers))
		for name, entry := range cfg.Servers {
			st := inspectAuthStatus(store, name)
			m := map[string]any{
				"url":                   entry.URL,
				"proxyUrl":              fmt.Sprintf("http://%s:%d/%s", cfg.Host, cfg.Port, name),
				"authMode":              st.AuthMode,
				"loggedIn":              st.LoggedIn,
				"hasRefreshToken":       st.HasRefreshToken,
				"hasClientRegistration": st.HasClientRegistration,
				"scope":                 st.Scope,
				"issuer":                st.Issuer,
				"savedAt":               st.SavedAt,
				"expiresAt":             st.ExpiresAt,
			}
			if entry.Scope != "" {
				m["configuredScope"] = entry.Scope
			}
			if entry.ClientID != "" {
				m["configuredClientId"] = entry.ClientID
			}
			if entry.CallbackHost != "" {
				m["callbackHost"] = entry.CallbackHost
			}
			servers[name] = m
		}
		printJSON(map[string]any{
			"version":     appVersion,
			"configPath":  configPath(),
			"secretStore": store.Name(),
			"daemon":      daemon,
			"servers":     servers,
		})
		return nil

	case "serve":
		fs := flag.NewFlagSet("serve", flag.ContinueOnError)
		hostFlag := fs.String("host", "", "loopback host to bind")
		portFlag := fs.Int("port", 0, "port to bind")
		localTokenFlag := fs.String("local-token", "", "optional shared token required on incoming local requests (or set MCP_AUTHD_LOCAL_TOKEN)")
		localTokenStdin := fs.Bool("local-token-stdin", false, "read optional local token from stdin/tty")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		cfg, err := loadConfig()
		if err != nil {
			return err
		}
		if *hostFlag != "" {
			cfg.Host = *hostFlag
		}
		if *portFlag != 0 {
			cfg.Port = *portFlag
		}
		if !isLoopbackHost(cfg.Host) {
			return fmt.Errorf("refusing to bind non-loopback host %q", cfg.Host)
		}
		localToken := strings.TrimSpace(*localTokenFlag)
		if *localTokenStdin {
			localToken, err = readSecretFromStdinOrTTY("Local daemon token: ")
			if err != nil {
				return err
			}
		}
		if localToken == "" {
			localToken = strings.TrimSpace(os.Getenv("MCP_AUTHD_LOCAL_TOKEN"))
		}

		proxy := newProxyServer(cfg, store, localToken)
		ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", cfg.Host, cfg.Port))
		if err != nil {
			return err
		}
		httpSrv := &http.Server{
			Handler:           proxy,
			ReadHeaderTimeout: 30 * time.Second,
			IdleTimeout:       90 * time.Second,
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		go func() {
			<-ctx.Done()
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(shutCtx)
		}()
		fmt.Fprintf(os.Stderr, "[mcp-authd] listening on http://%s:%d (store=%s, localAuth=%v)\n", cfg.Host, cfg.Port, store.Name(), localToken != "")
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil

	case "install-service":
		fs := flag.NewFlagSet("install-service", flag.ContinueOnError)
		hostFlag := fs.String("host", "", "loopback host to bind")
		portFlag := fs.Int("port", 0, "port to bind")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		cfg, err := loadConfig()
		if err != nil {
			return err
		}
		host := cfg.Host
		port := cfg.Port
		if *hostFlag != "" {
			host = *hostFlag
		}
		if *portFlag != 0 {
			port = *portFlag
		}
		if !isLoopbackHost(host) {
			return fmt.Errorf("refusing to bind non-loopback host %q", host)
		}
		res, err := installService(host, port)
		if err != nil {
			return err
		}
		printJSON(res)
		return nil

	case "uninstall-service":
		res, err := uninstallService()
		if err != nil {
			return err
		}
		printJSON(res)
		return nil

	default:
		return fmt.Errorf("unknown command %q; run mcp-authd --help", cmd)
	}
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
