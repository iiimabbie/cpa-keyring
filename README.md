<div align="center">
  <img src="logo.png" width="120" alt="keyring logo">

  # CPA Keyring

  *Executor-owned credential pool, protected model aliases, and fail-closed per-key bindings for [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI)*

  [![Release](https://img.shields.io/github/v/release/iiimabbie/cpa-keyring?style=flat-square)](https://github.com/iiimabbie/cpa-keyring/releases)
  [![CLIProxyAPI](https://img.shields.io/badge/CLIProxyAPI-v8.1.7+-3c873a?style=flat-square)](https://github.com/router-for-me/CLIProxyAPI)
  [![License](https://img.shields.io/badge/License-MIT-blue?style=flat-square)](LICENSE)

  [Features](#features) • [How It Works](#how-it-works) • [Installation](#installation) • [Configuration](#configuration) • [Limitations](#limitations) • [繁體中文](README.zh-TW.md)

</div>

CPA Keyring provides fail-closed upstream account and model bindings for a single standalone (non-Home) CLIProxyAPI instance without modifying CPA core. Protected upstream API keys live exclusively inside Keyring's own executor rather than CPA's native credential pool, and protected model aliases stay out of CPA's shared model registry.

## Features

- **Executor-owned credential pool**: move protected OpenAI-compatible API keys out of CPA's native auth pool so only Keyring's executor can use them.
- **Fail-closed authorization**: before any upstream call, Keyring validates the host-authenticated `caller_scope` against configured account and alias bindings. Missing identity, missing policy, disallowed aliases, or unavailable bound accounts deny the request with zero upstream calls.
- **Authorized-only retries**: retryable upstream errors (`429`, `5xx`, transport errors, or revoked upstream credentials) fail over strictly inside the caller's bound accounts, ordered by priority, and never switch accounts after streaming has started.
- **Private model discovery**: protected aliases stay out of CPA's shared model registry. Keyring injects only authorized aliases into OpenAI (`object: "list"`) and Claude (`has_more`) responses for `GET /v1/models` and `GET /v1/models/{id}`. If Keyring is missing, disabled, or fails to load, private aliases are never exposed.
- **Static management page**: served at `/v0/resource/plugins/keyring/open` as immutable embedded HTML with a strict CSP (`connect-src 'self'`). All reads and writes go strictly through CPA's authenticated `/v0/management/...` routes.
- **Environment-variable secrets (`api_key_env`)**: reference upstream API keys via environment variable names so plaintext upstream keys do not need to live in `config.yaml`.

## How It Works

1. **Isolation by ownership**: protected upstream API keys are configured under `plugins.configs.keyring` (preferably via `api_key_env`) and never registered as CPA native credentials.
2. **Namespace routing (`model.route`)**: Keyring requires a non-empty lowercase `alias_prefix` (default `keyring/`, rejecting `acp/`). Any request matching `alias_prefix*` is routed to Keyring's own executor (`TargetKind: "self"`).
3. **Host-authenticated identity**: both `executor.*` and `response.intercept_after` trust only host-populated `Metadata["caller_scope"]` set by CPA's `AuthMiddleware` (never falling back to raw request headers).
4. **Host HTTP transport**: outbound calls to `upstream.base_url + "/chat/completions"` use CPA's `host.http.do` / `host.http.do_stream` callbacks, inheriting CPA proxy policy, request logging, cancellation, and cross-origin redirect credential stripping. Caller authorization headers are never forwarded upstream.

## Installation

1. Download the zip for your platform from [Releases](https://github.com/iiimabbie/cpa-keyring/releases). Native builds are provided for Linux, macOS, and Windows on both `amd64` and `arm64`, along with `checksums.txt`.
2. Extract the dynamic library (`keyring.so`, `keyring.dylib`, or `keyring.dll`) into your CPA plugin directory (`plugins/` or `plugins/<os>/<arch>/`).
3. Enable plugins in `config.yaml` and restart CPA:

   ```yaml
   plugins:
     enabled: true
     dir: plugins
     configs:
       keyring:
         enabled: true
         priority: 100
   ```

Once loaded, open **Keyring** from the CPA management center plugin menu, or configure `plugins.configs.keyring` directly in `config.yaml`.

## Configuration

```yaml
plugins:
  configs:
    keyring:
      enabled: true
      priority: 100
      alias_prefix: "keyring/"
      upstream:
        base_url: "https://api.openai.com/v1"
        timeout_seconds: 120
        accounts:
          - id: "team-a-primary"
            name: "Team A Primary"
            api_key_env: "KEYRING_TEAM_A_PRIMARY"
            priority: 20
            enabled: true
          - id: "team-a-backup"
            name: "Team A Backup"
            api_key_env: "KEYRING_TEAM_A_BACKUP"
            priority: 10
            enabled: true
      aliases:
        - id: "keyring/gpt-4.1"
          upstream_model: "gpt-4.1"
          owned_by: "team-a"
      keys:
        - scope: "<64-character lowercase hex caller_scope>"
          name: "Team A"
          note: "Production app"
          accounts: ["team-a-primary", "team-a-backup"]
          aliases: ["keyring/gpt-4.1"]
```

- `scope` is the lowercase hex SHA-256 of `cli-proxy-api:caller-scope:v1\x00` followed by the client API key. The management page computes it locally so client keys are never stored in plain text.
- Each account must set either `api_key_env` (recommended) or inline `api_key`, not both.
- `aliases` in a key rule accept exact configured alias IDs or `*`/`?` glob patterns matched strictly against configured aliases.
- A client key with no rule, no bound accounts, or no matching alias is denied (`403`) on protected aliases.

## Limitations

V1 intentionally narrows its scope so that every enforced boundary is verifiable against CPA's plugin host contract:

> [!IMPORTANT]
> - **Standalone non-Home CPA only**: Home mode disables `ModelRouter -> self` and local management/resource routes. Keyring does not support Home mode and will make zero calls to protected upstream credentials when Home mode is enabled.
> - **Executor-owned API-key pool only**: V1 supports one OpenAI-compatible API-key upstream (`/chat/completions`). It does not bind or reuse CPA-native OAuth credentials or CPA's native provider pools.
> - **Distinct alias namespace**: choose an `alias_prefix` (default `keyring/`) that does not overlap with models registered by CPA native providers or another `ModelRouter` plugin. If Keyring is disabled or a higher-priority `ModelRouter` claims a colliding name, CPA may route that name elsewhere (never using Keyring's protected credentials).

> [!NOTE]
> - **Chat endpoints only**: CPA automatically translates OpenAI Chat Completions, OpenAI Responses, Claude Messages, and Gemini chat requests into `chat-completions` for Keyring's executor. Non-chat endpoints (`/v1/images/*`, `/v1/audio/speech`, `/v1/tts`, `/v1/videos/*`) and `count_tokens` (`501 not_implemented`) are not supported in V1.
> - **Thinking suffixes**: protected aliases with `(...)` thinking suffixes (e.g. `keyring/gpt-4.1(high)`) are captured by `model.route` and explicitly rejected with `400` in V1.
> - **Model discovery formats**: authorized aliases are injected into OpenAI (`object: "list"`) and Claude (`has_more`) responses on `GET /v1/models` and `GET /v1/models/{id}`. `GET /v1beta/models/{name}` bypasses CPA response interceptors and returns `404` for unregistered aliases (never leaking private aliases). Codex `slug` and Grok lists are left unchanged.
> - **Inline `api_key` visibility**: CPA's authenticated `GET /v0/management/plugins/keyring/config` returns the raw plugin config object. Prefer `api_key_env` so upstream secrets are never stored in `config.yaml` or returned by management config reads.

## Building and Testing

Requires Go 1.26+ and a C compiler (`CGO_ENABLED=1`).

```bash
# Build shared library
CGO_ENABLED=1 go build -buildmode=c-shared -o keyring.so .

# Run Tier 1 unit, RPC, streaming, and security regression tests
go test -race ./...

# Run Tier 2 real CLIProxyAPI host integration tests (compiles keyring.so + competing fixtures)
(cd integration && go test -v ./...)
```
