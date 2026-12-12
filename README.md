# mcp-authd

**Log in once, share remote MCP OAuth sessions across Claude Code, Codex, Cursor, and Gemini CLI / Antigravity — zero aggregation, zero dependencies.**

`mcp-authd` is a lightweight, single-binary local authentication daemon (pure Go stdlib, ~7 MB binary, ~13 MB RSS) for remote **Streamable HTTP** Model Context Protocol (MCP) servers. It handles OAuth 2.1 login, token refresh, and OS keychain storage in one place while transparently passing MCP traffic straight through so every coding agent keeps its native MCP experience.

## Why `mcp-authd`?

| Approach | Examples | Trade-off |
| :--- | :--- | :--- |
| **Native per-agent OAuth** | Built-in Claude / Codex / Cursor OAuth | Must repeat OAuth login in every agent; tokens fragmented across configs |
| **MCP Aggregators / Hubs** | `mcpproxy-go`, `MetaMCP`, `1mcp` | Wraps all servers behind meta-tools & a web UI; overrides native agent tool schemas & approval UX |
| **Stdio Bridges** | `mcp-remote`, `mcp-proxy` | Spawns separate stdio subprocesses per agent instead of using native Streamable HTTP |
| **`mcp-authd`** | This repo | **Auth-only transparent passthrough.** One login in OS keychain, native Streamable HTTP per server (`Mcp-Session-Id` preserved, zero tool rewriting) |

## Features

- **Zero external dependencies**: 100% Go standard library (`net/http`, `crypto/sha256`, `crypto/subtle`, `sync`).
- **All three remote MCP auth modes**:
  1. **OAuth 2.1 with Dynamic Client Registration (DCR)** — RFC 9728 Protected Resource Metadata, RFC 8414 / OIDC discovery, RFC 7591 DCR (respecting `grant_types_supported` and `token_endpoint_auth_methods_supported`), RFC 8707 resource indicators, PKCE `S256`, `state` CSRF validation, and singleflight refresh rotation.
  2. **OAuth 2.1 with pre-registered static client** (`--client-id`, optional `--client-secret-stdin`, `--callback-host localhost`) — skips DCR for providers requiring a developer app.
  3. **Static Bearer token** (`set-token <name>`) — keeps PAT / system-user tokens in the OS secret store instead of plaintext agent configs.
- **Native OS secret storage**:
  - **macOS**: Login Keychain via `/usr/bin/security -i` stdin (secrets never appear in `argv`).
  - **Linux**: freedesktop Secret Service (`secret-tool` stdin) when available, with automatic `0600` file fallback (`~/.local/state/mcp-authd/secrets/`) on headless Linux / SSH / WSL.
- **Transparent Streamable HTTP & SSE passthrough**: Preserves per-agent `Mcp-Session-Id` headers and flushes streaming responses immediately.
- **Hardened loopback proxy**:
  - Binds strictly to loopback (`127.0.0.1` by default).
  - Rejects requests with a browser `Origin` header (`403 Forbidden`) to block cross-origin webpage CSRF.
  - Rejects non-loopback `Host` headers (`403 Forbidden`) to block DNS rebinding.
  - Optional `--local-token` / `MCP_AUTHD_LOCAL_TOKEN` for local process-to-process authentication (stripped before forwarding upstream).
- **One-command background service**: `mcp-authd install-service` sets up macOS `launchd` LaunchAgent or Linux `systemd --user`.

## Install

### Homebrew (macOS & Linux)

```sh
brew install jongwan56/tap/mcp-authd
```

### Go

```sh
go install github.com/jongwan56/mcp-authd@latest
```

### Prebuilt binaries

Download tarballs for macOS (`arm64`, `amd64`) and Linux (`arm64`, `amd64`) from [GitHub Releases](https://github.com/jongwan56/mcp-authd/releases).

## Quickstart

```sh
# 1. Start the background daemon on http://127.0.0.1:18100
mcp-authd install-service

# 2. Register a remote MCP server and log in once
mcp-authd add linear https://mcp.linear.app/mcp --scope read
mcp-authd login linear

# 3. Check status
mcp-authd status
```

Point any MCP client to `http://127.0.0.1:18100/linear`.

## Authentication Modes

### 1. OAuth 2.1 with Dynamic Client Registration (default)

```sh
mcp-authd add linear https://mcp.linear.app/mcp --scope read
mcp-authd login linear
```

### 2. Pre-registered OAuth App (skips DCR)

```sh
mcp-authd add my-app https://mcp.example.com/mcp \
  --client-id YOUR_CLIENT_ID \
  --client-secret-stdin \
  --callback-host localhost
mcp-authd login my-app
```

### 3. Static Bearer Token (PAT / System User Token)

```sh
mcp-authd add my-token-mcp https://mcp.example.com/mcp
mcp-authd set-token my-token-mcp
# or pipe from a password manager / stdin:
# my-secret-tool | mcp-authd set-token my-token-mcp
```

## Agent Configuration

All agents share the exact same loopback URL per server without duplicating tokens or running separate OAuth flows.

### Claude Code (`~/.claude.json` or `.mcp.json`)

```json
{
  "mcpServers": {
    "linear": {
      "type": "http",
      "url": "http://127.0.0.1:18100/linear"
    }
  }
}
```

### Codex (`~/.codex/config.toml`)

```toml
[mcp_servers.linear]
url = "http://127.0.0.1:18100/linear"
```

### Cursor (`~/.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "linear": {
      "url": "http://127.0.0.1:18100/linear"
    }
  }
}
```

### Gemini CLI / Antigravity (`mcp_config.json`)

```json
{
  "mcpServers": {
    "linear": {
      "serverUrl": "http://127.0.0.1:18100/linear"
    }
  }
}
```

### Rulesync (`.rulesync/mcp.jsonc`)

```jsonc
{
  "mcpServers": {
    "linear": {
      "type": "http",
      "url": "http://127.0.0.1:18100/linear"
    }
  }
}
```

## Optional Local Authentication (`--local-token`)

By default, `mcp-authd` relies on loopback binding + `Origin` blocking + `Host` allowlisting so agent configs need only a single `url` line. If you also want to restrict access between local OS processes, pass a shared token:

```sh
export MCP_AUTHD_LOCAL_TOKEN="$(openssl rand -hex 32)"
mcp-authd serve
```

Clients then send either `X-MCP-Authd-Token: <token>` or `Authorization: Bearer <token>`. `mcp-authd` verifies it in constant time and strips it before injecting the upstream OAuth Bearer token.

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `MCP_AUTHD_CONFIG_DIR` | `~/.config/mcp-authd` (or `$XDG_CONFIG_HOME/mcp-authd`) | Directory storing `config.json` |
| `MCP_AUTHD_STATE_DIR` | `~/.local/state/mcp-authd` (or `$XDG_STATE_HOME/mcp-authd`) | Directory storing discovery cache and file-store fallback |
| `MCP_AUTHD_STORE` | `auto` | Secret store backend: `auto`, `keychain`, `secret-tool`, or `file` |
| `MCP_AUTHD_KEYCHAIN_SERVICE` | `mcp-authd` | Service name used in macOS Keychain / Linux Secret Service |
| `MCP_AUTHD_LOCAL_TOKEN` | *(empty)* | Optional shared secret required on incoming local daemon requests |

## License

[MIT](LICENSE)
