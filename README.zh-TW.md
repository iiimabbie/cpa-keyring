<div align="center">
  <img src="logo.png" width="120" alt="keyring logo">

  # CPA Keyring

  *替 [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) 的每把 key 取名字、綁帳號、限模型*

  [![Release](https://img.shields.io/github/v/release/iiimabbie/cpa-keyring?style=flat-square)](https://github.com/iiimabbie/cpa-keyring/releases)
  [![CLIProxyAPI](https://img.shields.io/badge/CLIProxyAPI-v8.1.31-3c873a?style=flat-square)](https://github.com/router-for-me/CLIProxyAPI)
  [![License](https://img.shields.io/badge/License-MITNC--1.0-blue?style=flat-square)](LICENSE)

  [功能](#功能) • [安裝](#安裝) • [使用](#使用) • [限制](#限制) • [English](README.md)

</div>

CLIProxyAPI 對每把客戶端 key 一視同仁，任何 key 都能用任何上游帳號和任何模型。keyring 讓你替每把 key 取名字、寫備註，指定它只能走哪些帳號、只能叫哪些模型，全部在 CPA 管理中心裡的頁面完成。

## 功能

- **名稱與備註**：替每把 key 標上名字。名字存在伺服器上，重啟、換瀏覽器或清掉網站資料都不會不見。
- **綁定帳號（雙層防護）**：讓 key 只走指定的上游帳號。`scheduler.pick` 只從允許的可用帳號挑選（無可用帳號回 `503`，有設定 `auths` 但缺呼叫者身分時 fail-closed 回 `401`）；`request.intercept_after` 會在送出上游請求前再次驗證 `selected_auth_id`（未授權回 `403`，缺身分回 `401`）。未設定 `auths` 的 key（含純命名規則）仍維持走 CPA 原生路由。
- **限制模型**：用 `*`、`?` 萬用字元設定允許或禁止的模型。禁止優先；允許清單留空代表全部可用。
- **模型清單過濾**：`/v1/models` 只列出這把 key 能用的模型。
- **管理頁**：從管理中心的插件選單打開，沿用原本的登入，頁面上的 key 會遮罩顯示。
- **檢查更新**：頁面右上角的按鈕會拿目前版本和 GitHub 上最新的 release 比對。
- **即裝即用**：規則存在 CPA 自己的 `config.yaml`，改了不用重啟，也不需要另外跑資料庫或其他服務。

沒有設定規則的 key，行為跟原本完全一樣。所有欄位都空白的 key 不會寫進設定檔。

## 安裝

1. 從 [Releases](https://github.com/iiimabbie/cpa-keyring/releases) 下載對應平台的 zip。Linux、macOS、Windows 都提供 amd64 和 arm64。
2. 解壓到 CPA 的插件目錄，`plugins/` 或 `plugins/<os>/<arch>/` 都可以（例如 `plugins/linux/amd64/`）。
3. 確認 `config.yaml` 有開啟插件，再重啟 CPA：

   ```yaml
   plugins:
     enabled: true
     dir: plugins
   ```

CPA 載入後，管理中心的插件選單就會出現 keyring。

## 使用

從插件選單打開 **keyring**，頁面會列出你的客戶端 key 和上游帳號。每把 key 可以填名字和備註、勾選能用的帳號、填入允許或禁止的模型。按下儲存就會寫進 `config.yaml`，CPA 馬上套用。

也可以直接改設定檔：

```yaml
plugins:
  configs:
    keyring:
      enabled: true
      keys:
        - scope: "<64 字元的 caller scope>"
          name: A 組
          note: 設計組共用
          auths: ["account-a.json", "team-*"]
          allow_models: ["gpt-*", "claude-*"]
          deny_models: ["*-preview"]
```

`scope` 用來識別 key，不必把 key 明文寫進設定。它是 `cli-proxy-api:caller-scope:v1\x00` 接上 key 之後算出的 SHA-256（小寫十六進位），用管理頁設定時會自動填好。`auths` 可以填 auth 檔名、auth ID 或萬用字元。

## 限制

以下說明 CLIProxyAPI v8.1.31 宿主層的實際邊界：

> [!NOTE]
> - **用網址參數驗證的模型清單**：如果客戶端呼叫 `/v1/models` 時只用 `?key=` 或 `?auth_token=` 驗證，CPA 不會告訴插件是誰在呼叫，清單就不會過濾。用 header 帶 key 才會過濾。
> - **查詢單一模型**：`GET /v1beta/models/{name}` 不經過插件過濾，被禁止的模型仍查得到，但實際呼叫會被 `request.intercept_before` 擋下。
> - **同一個請求帶多把 key**：清單過濾會用第一個對得上 keyring 規則的 header。每個請求只帶一把 key，撤銷的 key 也記得刪掉規則。
> - **缺少呼叫者身分**：只要有設定 `auths` 或模型規則，請求若缺少有效的 64 字元小寫 hex `caller_scope`，會 fail-closed 回傳 `401`（`missing_caller_scope`），不會退回原生排程。具有合法 `caller_scope` 但未設定 `auths` 的 key 仍走 CPA 原生路由。

> [!WARNING]
> - **外掛需載入且啟用才會生效**：若 keyring 停用或未被 CPA 載入，請求會退回 CPA 原生排程與分流。
> - **多個排程插件**：若較高優先度的其他排程插件選到或委派到未授權帳號，keyring 的 `request.intercept_after` 仍會在送出上游前攔截並回傳 `403`（但無法重路由）。仍建議將 keyring 的 `priority` 設為最高，讓 `scheduler.pick` 優先挑選正確帳號。
> - **Home 模式**：Home 模式會跳過外掛 scheduler 並停用管理頁，keyring 無法參與選號，但 `request.intercept_after` 仍會攔截未授權的 `selected_auth_id` 並回傳 `403`（無法重路由）。
> - **寫在設定檔裡的 OpenAI 相容 key**：管理 API 不會列出這類帳號，頁面上無法勾選，請手動在 `auths` 填 `openai-compatibility:<provider 名稱>:*`，provider 名稱用小寫。

## 從原始碼建置

需要 Go 1.26 和 C 編譯器。

```bash
CGO_ENABLED=1 go build -buildmode=c-shared -o keyring.so .
go test ./...
```
