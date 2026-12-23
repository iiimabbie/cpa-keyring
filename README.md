<div align="center">
  <img src="logo.png" width="120" alt="keyring logo">

  # CPA Keyring

  *Per-key names, account bindings and model rules for [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI)*

  [![Release](https://img.shields.io/github/v/release/iiimabbie/cpa-keyring?style=flat-square)](https://github.com/iiimabbie/cpa-keyring/releases)
  [![CLIProxyAPI](https://img.shields.io/badge/CLIProxyAPI-v8.1.31-3c873a?style=flat-square)](https://github.com/router-for-me/CLIProxyAPI)
  [![License](https://img.shields.io/badge/License-MITNC--1.0-blue?style=flat-square)](LICENSE)

  [Features](#features) • [Installation](#installation) • [Usage](#usage) • [Limitations](#limitations) • [繁體中文](README.zh-TW.md)

</div>

CLIProxyAPI treats every client key the same: any key can use any upstream account and any model. keyring lets you give each key its own name and note, pin it to specific accounts, and limit which models it can call. Everything is managed from a page inside the CPA management center.

## Features

- **Names and notes**: label each client key. Names are saved on the server, so they survive restarts, other browsers and cleared site data.
- **Account binding (two-layer enforcement)**: pin a key to one or more upstream accounts. `scheduler.pick` selects only from allowed active credentials (returning `503` if none is available, or `401` if caller identity is missing when bindings exist), and `request.intercept_after` verifies `selected_auth_id` before any upstream call (`403` if unauthorized, `401` if caller identity is missing). Keys without `auths` (including name-only rules) continue using CPA's native routing.
- **Model rules**: allow or deny models per key with `*` and `?` wildcards. Deny wins, and an empty allow list means every model is allowed.
- **Filtered model list**: `/v1/models` only shows the models a key is allowed to use.
- **Management page**: opens from the plugin menu in the management center and reuses your existing login. Client keys are masked on the page.
- **Update check**: a button in the page header compares your version with the latest GitHub release.
- **No extra setup**: rules live in CPA's own `config.yaml` and reload without a restart. There is no database or other service to run.

Keys without a rule behave exactly as before. A key whose fields are all empty is not written to the configuration.

## Installation

1. Download the zip for your platform from [Releases](https://github.com/iiimabbie/cpa-keyring/releases). Builds are provided for Linux, macOS and Windows on both amd64 and arm64.
2. Extract it into your CPA plugin directory, either `plugins/` or `plugins/<os>/<arch>/` (for example `plugins/linux/amd64/`).
3. Make sure plugins are enabled in `config.yaml`, then restart CPA:

   ```yaml
   plugins:
     enabled: true
     dir: plugins
   ```

keyring appears in the plugin menu of the management center once CPA has loaded it.

## Usage

Open **keyring** from the plugin menu. The page lists your client keys and upstream accounts. For each key you can set a name and note, tick the accounts it may use, and fill in allowed or denied models. Saving writes the rules to `config.yaml` and CPA applies them right away.

You can also edit the configuration by hand:

```yaml
plugins:
  configs:
    keyring:
      enabled: true
      keys:
        - scope: "<64-character caller scope>"
          name: Team A
          note: Shared by the design team
          auths: ["account-a.json", "team-*"]
          allow_models: ["gpt-*", "claude-*"]
          deny_models: ["*-preview"]
```

`scope` identifies the key without storing it in plain text. It is the lowercase hex SHA-256 of `cli-proxy-api:caller-scope:v1\x00` followed by the key. The management page fills it in for you. `auths` accepts auth file names, auth IDs or wildcard patterns.

## Limitations

These describe the host-layer boundaries in CLIProxyAPI v8.1.31:

> [!NOTE]
> - **Model list via query key**: if a client authenticates `/v1/models` only with `?key=` or `?auth_token=`, CPA does not tell the plugin who is calling, so the list is returned unfiltered. With a header key it is filtered.
> - **Single model lookup**: `GET /v1beta/models/{name}` skips plugin filtering, so a denied model can still be looked up by name. Calling it is still blocked by `request.intercept_before`.
> - **Multiple credentials in one request**: list filtering uses the first header that matches a keyring rule. Send one key per request and remove rules for revoked keys.
> - **Missing caller identity**: when `auths` or model rules are configured, requests missing a valid 64-char hex `caller_scope` fail closed with `401` (`missing_caller_scope`) instead of falling back to native routing. Keys with a valid `caller_scope` and no `auths` rule still use CPA's native routing.

> [!WARNING]
> - **Plugin must be loaded and enabled**: keyring can only enforce rules while loaded and enabled in CPA. If the plugin is disabled or not loaded, CPA falls back to its native scheduler and routing.
> - **Multiple scheduler plugins**: if another higher-priority scheduler plugin picks or delegates to an unauthorized credential, keyring's `request.intercept_after` still blocks it with `403` before any upstream call, though it cannot re-route the request. Set keyring's `priority` highest so `scheduler.pick` runs first.
> - **Home mode**: Home mode bypasses plugin schedulers and disables the management page, so keyring cannot steer selection there, though `request.intercept_after` still blocks unauthorized `selected_auth_id` selections with `403` (without re-routing).
> - **Config-based OpenAI-compatible keys** are not listed by the management API, so they cannot be ticked on the page. Add them to `auths` by hand as `openai-compatibility:<provider name>:*`, with the provider name in lowercase.

## Building from source

Requires Go 1.26 and a C compiler.

```bash
CGO_ENABLED=1 go build -buildmode=c-shared -o keyring.so .
go test ./...
```
