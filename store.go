package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

var safeKeychainKeyRe = regexp.MustCompile(`^[a-zA-Z0-9._:-]+$`)

type SecretStore interface {
	Name() string
	GetJSON(account string, dst any) (bool, error)
	SetJSON(account string, val any) error
	Delete(account string) error
}

func newDefaultSecretStore() (SecretStore, error) {
	service := keychainServiceName()
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("MCP_AUTHD_STORE")))
	switch mode {
	case "", "auto":
		switch runtime.GOOS {
		case "darwin":
			return &MacKeychainStore{Service: service}, nil
		case "linux":
			if hasSecretTool() {
				return &LinuxSecretToolStore{Service: service}, nil
			}
			return newFileSecretStore(), nil
		default:
			return newFileSecretStore(), nil
		}
	case "keychain":
		return &MacKeychainStore{Service: service}, nil
	case "secret-tool":
		return &LinuxSecretToolStore{Service: service}, nil
	case "file":
		return newFileSecretStore(), nil
	default:
		return nil, fmt.Errorf("invalid MCP_AUTHD_STORE %q: expected auto, keychain, secret-tool, or file", mode)
	}
}

func hasSecretTool() bool {
	if os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		return false
	}
	_, err := exec.LookPath("secret-tool")
	return err == nil
}

func validateKeychainKey(label, val string) error {
	if !safeKeychainKeyRe.MatchString(val) {
		return fmt.Errorf("invalid secret store %s %q", label, val)
	}
	return nil
}

// MacKeychainStore stores credentials in the macOS Login Keychain via /usr/bin/security.
type MacKeychainStore struct {
	Service string
}

func (k *MacKeychainStore) Name() string { return "keychain" }

func (k *MacKeychainStore) GetJSON(account string, dst any) (bool, error) {
	if err := validateKeychainKey("account", account); err != nil {
		return false, err
	}
	if err := validateKeychainKey("service", k.Service); err != nil {
		return false, err
	}
	cmd := exec.Command("/usr/bin/security", "find-generic-password", "-a", account, "-s", k.Service, "-w")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 44 {
			return false, nil
		}
		if strings.Contains(stderr.String(), "could not be found") {
			return false, nil
		}
		return false, fmt.Errorf("keychain read %q: %s", account, strings.TrimSpace(stderr.String()))
	}
	raw := strings.TrimSpace(stdout.String())
	if raw == "" {
		return false, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return false, fmt.Errorf("keychain decode %q: %w", account, err)
	}
	if err := json.Unmarshal(decoded, dst); err != nil {
		return false, fmt.Errorf("keychain unmarshal %q: %w", account, err)
	}
	return true, nil
}

func (k *MacKeychainStore) SetJSON(account string, val any) error {
	if err := validateKeychainKey("account", account); err != nil {
		return err
	}
	if err := validateKeychainKey("service", k.Service); err != nil {
		return err
	}
	data, err := json.Marshal(val)
	if err != nil {
		return err
	}
	encoded := base64.StdEncoding.EncodeToString(data)
	// Use `security -i` stdin so secret material never appears in process argv.
	cmd := exec.Command("/usr/bin/security", "-i")
	cmd.Stdin = strings.NewReader(fmt.Sprintf("add-generic-password -U -a %q -s %q -w %q\n", account, k.Service, encoded))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("keychain write %q: %s", account, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func (k *MacKeychainStore) Delete(account string) error {
	if err := validateKeychainKey("account", account); err != nil {
		return err
	}
	if err := validateKeychainKey("service", k.Service); err != nil {
		return err
	}
	cmd := exec.Command("/usr/bin/security", "delete-generic-password", "-a", account, "-s", k.Service)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 44 {
			return nil
		}
		if strings.Contains(stderr.String(), "could not be found") {
			return nil
		}
		return fmt.Errorf("keychain delete %q: %s", account, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// LinuxSecretToolStore stores credentials in the freedesktop Secret Service (GNOME Keyring / KWallet)
// via `secret-tool`, passing secrets exclusively over stdin.
type LinuxSecretToolStore struct {
	Service string
}

func (s *LinuxSecretToolStore) Name() string { return "secret-tool" }

func (s *LinuxSecretToolStore) GetJSON(account string, dst any) (bool, error) {
	if err := validateKeychainKey("account", account); err != nil {
		return false, err
	}
	if err := validateKeychainKey("service", s.Service); err != nil {
		return false, err
	}
	cmd := exec.Command("secret-tool", "lookup", "service", s.Service, "account", account)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok && exitErr.ExitCode() == 1 && strings.TrimSpace(stderr.String()) == "" {
			return false, nil
		}
		return false, fmt.Errorf("secret-tool read %q: %s", account, strings.TrimSpace(stderr.String()))
	}
	raw := strings.TrimSpace(stdout.String())
	if raw == "" {
		return false, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return false, fmt.Errorf("secret-tool decode %q: %w", account, err)
	}
	if err := json.Unmarshal(decoded, dst); err != nil {
		return false, fmt.Errorf("secret-tool unmarshal %q: %w", account, err)
	}
	return true, nil
}

func (s *LinuxSecretToolStore) SetJSON(account string, val any) error {
	if err := validateKeychainKey("account", account); err != nil {
		return err
	}
	if err := validateKeychainKey("service", s.Service); err != nil {
		return err
	}
	data, err := json.Marshal(val)
	if err != nil {
		return err
	}
	encoded := base64.StdEncoding.EncodeToString(data)
	cmd := exec.Command("secret-tool", "store", "--label", fmt.Sprintf("%s (%s)", s.Service, account), "service", s.Service, "account", account)
	cmd.Stdin = strings.NewReader(encoded)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("secret-tool write %q: %s", account, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func (s *LinuxSecretToolStore) Delete(account string) error {
	if err := validateKeychainKey("account", account); err != nil {
		return err
	}
	if err := validateKeychainKey("service", s.Service); err != nil {
		return err
	}
	cmd := exec.Command("secret-tool", "clear", "service", s.Service, "account", account)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("secret-tool delete %q: %s", account, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// FileSecretStore stores credentials in 0600 files inside a 0700 directory.
// Used automatically on headless Linux / SSH / WSL when freedesktop Secret Service is unavailable.
type FileSecretStore struct {
	Dir string
}

func newFileSecretStore() *FileSecretStore {
	return &FileSecretStore{Dir: filepath.Join(stateDir(), "secrets")}
}

func (f *FileSecretStore) Name() string { return "file" }

func (f *FileSecretStore) entryPath(account string) (string, error) {
	if err := validateKeychainKey("account", account); err != nil {
		return "", err
	}
	safe := strings.ReplaceAll(account, ":", "__")
	return filepath.Join(f.Dir, safe+".json"), nil
}

func (f *FileSecretStore) GetJSON(account string, dst any) (bool, error) {
	p, err := f.entryPath(account)
	if err != nil {
		return false, err
	}
	data, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return false, fmt.Errorf("secret file unmarshal %q: %w", account, err)
	}
	return true, nil
}

func (f *FileSecretStore) SetJSON(account string, val any) error {
	p, err := f.entryPath(account)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(f.Dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(val, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := fmt.Sprintf("%s.tmp.%d", p, os.Getpid())
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, p)
}

func (f *FileSecretStore) Delete(account string) error {
	p, err := f.entryPath(account)
	if err != nil {
		return err
	}
	err = os.Remove(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func tokensAccount(serverName string) string { return serverName + ":tokens" }
func clientAccount(serverName string) string { return serverName + ":client" }
