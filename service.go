package main

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const launchAgentLabel = "io.github.jongwan56.mcp-authd"

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func installService(host string, port int) (map[string]any, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("resolve executable path: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}

	switch runtime.GOOS {
	case "darwin":
		agentsDir := filepath.Join(home, "Library", "LaunchAgents")
		logsDir := filepath.Join(home, "Library", "Logs", appName)
		if err := os.MkdirAll(agentsDir, 0o755); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(logsDir, 0o700); err != nil {
			return nil, err
		}
		plistPath := filepath.Join(agentsDir, launchAgentLabel+".plist")
		outLog := filepath.Join(logsDir, "stdout.log")
		errLog := filepath.Join(logsDir, "stderr.log")
		plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>serve</string>
    <string>--host</string>
    <string>%s</string>
    <string>--port</string>
    <string>%d</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>%s</string>
  <key>StandardErrorPath</key>
  <string>%s</string>
</dict>
</plist>
`, xmlEscape(launchAgentLabel), xmlEscape(exe), xmlEscape(host), port, xmlEscape(outLog), xmlEscape(errLog))

		if err := os.WriteFile(plistPath, []byte(plist), 0o644); err != nil {
			return nil, err
		}
		uid := strconv.Itoa(os.Getuid())
		domain := "gui/" + uid
		_ = exec.Command("/bin/launchctl", "bootout", domain+"/"+launchAgentLabel).Run()
		cmd := exec.Command("/bin/launchctl", "bootstrap", domain, plistPath)
		if out, err := cmd.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("launchctl bootstrap: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return map[string]any{
			"ok":      true,
			"manager": "launchd",
			"label":   launchAgentLabel,
			"path":    plistPath,
			"binary":  exe,
			"listen":  fmt.Sprintf("http://%s:%d", host, port),
		}, nil

	case "linux":
		unitDir := filepath.Join(home, ".config", "systemd", "user")
		if err := os.MkdirAll(unitDir, 0o755); err != nil {
			return nil, err
		}
		unitPath := filepath.Join(unitDir, appName+".service")
		unit := fmt.Sprintf(`[Unit]
Description=mcp-authd local OAuth 2.1 daemon for remote MCP servers
After=network-online.target

[Service]
Type=simple
ExecStart=%q serve --host %s --port %d
Restart=on-failure
RestartSec=2

[Install]
WantedBy=default.target
`, exe, host, port)
		if err := os.WriteFile(unitPath, []byte(unit), 0o644); err != nil {
			return nil, err
		}
		if out, err := exec.Command("systemctl", "--user", "daemon-reload").CombinedOutput(); err != nil {
			return nil, fmt.Errorf("systemctl daemon-reload: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		if out, err := exec.Command("systemctl", "--user", "enable", "--now", appName+".service").CombinedOutput(); err != nil {
			return nil, fmt.Errorf("systemctl enable --now: %w (%s)", err, strings.TrimSpace(string(out)))
		}
		return map[string]any{
			"ok":      true,
			"manager": "systemd-user",
			"unit":    appName + ".service",
			"path":    unitPath,
			"binary":  exe,
			"listen":  fmt.Sprintf("http://%s:%d", host, port),
		}, nil

	default:
		return nil, fmt.Errorf("install-service is supported on macOS and Linux (current OS: %s)", runtime.GOOS)
	}
}

func uninstallService() (map[string]any, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	switch runtime.GOOS {
	case "darwin":
		plistPath := filepath.Join(home, "Library", "LaunchAgents", launchAgentLabel+".plist")
		uid := strconv.Itoa(os.Getuid())
		_ = exec.Command("/bin/launchctl", "bootout", "gui/"+uid+"/"+launchAgentLabel).Run()
		if err := os.Remove(plistPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		return map[string]any{
			"ok":      true,
			"manager": "launchd",
			"removed": plistPath,
		}, nil

	case "linux":
		unitPath := filepath.Join(home, ".config", "systemd", "user", appName+".service")
		_ = exec.Command("systemctl", "--user", "disable", "--now", appName+".service").Run()
		if err := os.Remove(unitPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		_ = exec.Command("systemctl", "--user", "daemon-reload").Run()
		return map[string]any{
			"ok":      true,
			"manager": "systemd-user",
			"removed": unitPath,
		}, nil

	default:
		return nil, fmt.Errorf("uninstall-service is supported on macOS and Linux (current OS: %s)", runtime.GOOS)
	}
}
