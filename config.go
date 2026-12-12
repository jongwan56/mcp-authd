package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	appName                = "mcp-authd"
	defaultHost            = "127.0.0.1"
	defaultPort            = 18100
	defaultCallbackPort    = 18109
	defaultKeychainService = "mcp-authd"
)

// Overridden at release build time via -ldflags "-X main.appVersion=vX.Y.Z".
var appVersion = "0.1.0"

var serverNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

type ServerConfig struct {
	URL          string `json:"url"`
	Scope        string `json:"scope,omitempty"`
	ClientID     string `json:"clientId,omitempty"`
	ClientName   string `json:"clientName,omitempty"`
	CallbackHost string `json:"callbackHost,omitempty"`
	CallbackPort int    `json:"callbackPort,omitempty"`
}

type Config struct {
	Host    string                  `json:"host"`
	Port    int                     `json:"port"`
	Servers map[string]ServerConfig `json:"servers"`
}

func configDir() string {
	if v := os.Getenv("MCP_AUTHD_CONFIG_DIR"); v != "" {
		return v
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, appName)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".config", appName)
	}
	return filepath.Join(home, ".config", appName)
}

func configPath() string {
	return filepath.Join(configDir(), "config.json")
}

func stateDir() string {
	if v := os.Getenv("MCP_AUTHD_STATE_DIR"); v != "" {
		return v
	}
	if xdg := os.Getenv("XDG_STATE_HOME"); xdg != "" {
		return filepath.Join(xdg, appName)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".local", "state", appName)
	}
	return filepath.Join(home, ".local", "state", appName)
}

func keychainServiceName() string {
	if v := strings.TrimSpace(os.Getenv("MCP_AUTHD_KEYCHAIN_SERVICE")); v != "" {
		return v
	}
	return defaultKeychainService
}

func validateServerName(name string) error {
	if !serverNameRe.MatchString(name) || strings.HasPrefix(name, "_") {
		return fmt.Errorf("invalid server name %q: use 1-64 chars of [a-zA-Z0-9._-], not starting with '_'", name)
	}
	return nil
}

func validateServerURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", fmt.Errorf("invalid server URL %q: must be http:// or https://", raw)
	}
	return u.String(), nil
}

func validateCallbackHost(host string) (string, error) {
	if host == "" {
		return "", nil
	}
	if host != "127.0.0.1" && host != "localhost" {
		return "", fmt.Errorf("invalid callback host %q: must be 127.0.0.1 or localhost", host)
	}
	return host, nil
}

func loadConfig() (*Config, error) {
	path := configPath()
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Config{
			Host:    defaultHost,
			Port:    defaultPort,
			Servers: map[string]ServerConfig{},
		}, nil
	}
	if err != nil {
		return nil, err
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if cfg.Host == "" {
		cfg.Host = defaultHost
	}
	if cfg.Port == 0 {
		cfg.Port = defaultPort
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return nil, fmt.Errorf("invalid port %d in %s", cfg.Port, path)
	}
	if cfg.Servers == nil {
		cfg.Servers = map[string]ServerConfig{}
	}
	for name, srv := range cfg.Servers {
		if err := validateServerName(name); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		cleanURL, err := validateServerURL(srv.URL)
		if err != nil {
			return nil, fmt.Errorf("%s server %q: %w", path, name, err)
		}
		cleanCBHost, err := validateCallbackHost(srv.CallbackHost)
		if err != nil {
			return nil, fmt.Errorf("%s server %q: %w", path, name, err)
		}
		srv.URL = cleanURL
		srv.CallbackHost = cleanCBHost
		cfg.Servers[name] = srv
	}
	return &cfg, nil
}

func saveConfig(cfg *Config) error {
	dir := configDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	path := configPath()
	tmp := fmt.Sprintf("%s.tmp.%d", path, os.Getpid())
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func discoveryFilePath(serverName string) string {
	return filepath.Join(stateDir(), "discovery", serverName+".json")
}

func loadDiscoveryCache(serverName string) (*DiscoveryState, error) {
	data, err := os.ReadFile(discoveryFilePath(serverName))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st DiscoveryState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, nil
	}
	return &st, nil
}

func saveDiscoveryCache(serverName string, st *DiscoveryState) error {
	path := discoveryFilePath(serverName)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := fmt.Sprintf("%s.tmp.%d", path, os.Getpid())
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func deleteDiscoveryCache(serverName string) {
	_ = os.Remove(discoveryFilePath(serverName))
}
