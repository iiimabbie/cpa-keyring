<div align="center">
  <img src="logo.png" width="120" alt="keyring logo">

  # CPA Keyring

  *為 [CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) 提供獨立 Executor 憑證池、受保護模型別名與 fail-closed 用戶端金鑰綁定*

  [![Release](https://img.shields.io/github/v/release/iiimabbie/cpa-keyring?style=flat-square)](https://github.com/iiimabbie/cpa-keyring/releases)
  [![CLIProxyAPI](https://img.shields.io/badge/CLIProxyAPI-v8.1.7+-3c873a?style=flat-square)](https://github.com/router-for-me/CLIProxyAPI)
  [![License](https://img.shields.io/badge/License-MIT-blue?style=flat-square)](LICENSE)

  [功能](#功能) • [運作方式](#運作方式) • [安裝](#安裝) • [設定](#設定) • [限制](#限制) • [English](README.md)

</div>

CPA Keyring 在不修改 CLIProxyAPI 核心的前提下，為單機非 Home 模式的 CPA 實例提供 fail-closed 的上游帳號與模型綁定。受保護的上游 API 金鑰完全移出 CPA 原生憑證池、僅由 Keyring 自己的 Executor 持有；受保護的模型別名也不會進入 CPA 的共享模型註冊表。

## 功能

- **獨立 Executor 憑證池**：將受保護的 OpenAI 相容 API 金鑰交由 Keyring Executor 獨佔管理，不進入 CPA 原生 auth 池。
- **Fail-closed 授權檢查**：在發出任何上游呼叫前，依 CPA host 驗證過的 `caller_scope` 檢查帳號與別名綁定。缺少身分、無規則、別名不允許或無可用綁定帳號時直接拒絕，上游呼叫次數為 0。
- **僅限授權集合內重試**：遇到可重試錯誤（`429`、`5xx`、傳輸錯誤或單一上游憑證失效）時，依優先權僅在呼叫者已綁定的授權帳號之間故障轉移；串流送出首筆資料後絕不中途切換帳號。
- **私密模型探索**：受保護別名不進共享模型註冊表，僅透過 `response.intercept_after` 在 `GET /v1/models` 與 `GET /v1/models/{id}` 針對 OpenAI（`object: "list"`）與 Claude（`has_more`）格式注入授權別名。當外掛缺失、停用或載入失敗時，私密別名絕不曝露。
- **純靜態管理頁**：`/v0/resource/plugins/keyring/open` 僅回傳嵌入的靜態 HTML 與嚴格 CSP（`connect-src 'self'`），所有讀寫皆嚴格透過 CPA 驗證保護的 `/v0/management/...` 端點完成，不寫入瀏覽器草稿儲存空間。
- **環境變數金鑰（`api_key_env`）**：建議以環境變數名稱指定上游 API 金鑰，讓明文金鑰不必寫進 `config.yaml`。

## 運作方式

1. **憑證所有權隔離**：受保護的上游 API 金鑰只設定在 `plugins.configs.keyring`（建議用 `api_key_env`），不註冊為 CPA 原生憑證。
2. **專屬命名空間路由（`model.route`）**：強制設定非空小寫 `alias_prefix`（預設 `keyring/`，禁止 `acp/`）。所有符合 `alias_prefix*` 的請求一律導向 Keyring 自己的 Executor（`TargetKind: "self"`）。
3. **只信任 host 認證身分**：`executor.*` 與 `response.intercept_after` 只讀取 CPA `AuthMiddleware` 填入的 `Metadata["caller_scope"]`，絕不退回解析原始請求標頭。
4. **使用 CPA Host HTTP 通道**：所有送往 `upstream.base_url + "/chat/completions"` 的出站請求皆經由 `host.http.do` / `host.http.do_stream` 執行，自動繼承 CPA proxy 策略、請求日誌、取消機制與跨來源重導向憑證標頭剝離，且絕不將呼叫端認證標頭轉發至上游。

## 安裝

1. 從 [Releases](https://github.com/iiimabbie/cpa-keyring/releases) 下載對應平台的 zip（提供 Linux、macOS、Windows 的 `amd64` 與 `arm64` 共 6 平台原生建置與 `checksums.txt`）。
2. 將解壓後的動態函式庫（`keyring.so`、`keyring.dylib` 或 `keyring.dll`）放到 CPA 插件目錄（`plugins/` 或 `plugins/<os>/<arch>/`）。
3. 在 `config.yaml` 啟用插件並重啟 CPA：

   ```yaml
   plugins:
     enabled: true
     dir: plugins
     configs:
       keyring:
         enabled: true
         priority: 100
   ```

載入後即可從 CPA 管理中心的插件選單開啟 **Keyring** 頁面，或直接編輯 `config.yaml`。

## 設定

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
        - scope: "<64 字元小寫十六進位 caller_scope>"
          name: A 組
          note: 正式環境應用
          accounts: ["team-a-primary", "team-a-backup"]
          aliases: ["keyring/gpt-4.1"]
```

- `scope` 為 `cli-proxy-api:caller-scope:v1\x00` 接上用戶端 API 金鑰後計算出的小寫 SHA-256 十六進位字串，管理頁會在瀏覽器端計算，設定檔不存明文用戶端金鑰。
- 每個上游帳號必須填寫 `api_key_env`（推薦）或內嵌 `api_key` 二擇一。
- `keys[].aliases` 可填寫明確的別名 ID 或 `*`、`?` 萬用字元，僅會比對已設定的受保護別名。
- 沒有對應規則、未綁定帳號或無符合別名的用戶端金鑰，呼叫受保護別名時一律拒絕（`403`）。

## 限制

V1 刻意聚焦範圍，確保每項安全宣稱都能對齊 CPA plugin host 行為並通過整合測試驗證：

> [!IMPORTANT]
> - **僅支援單機非 Home 模式**：Home 模式會停用 `ModelRouter -> self` 與本地管理／資源路由。Keyring 不支援 Home 模式；在 Home 模式下不會對受保護上游憑證發出任何呼叫。
> - **僅支援獨立 API 金鑰憑證池**：V1 支援單一 OpenAI 相容 API 金鑰上游（`/chat/completions`），不支援綁定或重用 CPA 原生 OAuth 憑證與 CPA 原生帳號池。
> - **專屬別名命名空間**：請使用不會與 CPA 原生模型或其他 `ModelRouter` 插件撞名的 `alias_prefix`（預設 `keyring/`）。若外掛停用或有更高優先權的 `ModelRouter` 搶先攔截撞名模型，請求可能流向其他路由（但絕不會使用 Keyring 的受保護憑證）。

> [!NOTE]
> - **僅支援聊天相容端點**：CPA 會自動將 OpenAI Chat Completions、OpenAI Responses、Claude Messages 與 Gemini 聊天請求轉換為 `chat-completions` 交給 Keyring Executor；非聊天端點（`/v1/images/*`、`/v1/audio/speech`、`/v1/tts`、`/v1/videos/*`）與 `count_tokens`（回傳 `501 not_implemented`）不在 V1 支援範圍。
> - **不支援 thinking suffix**：含 `(...)` 後綴的受保護別名請求（如 `keyring/gpt-4.1(high)`）會由 `model.route` 攔截並在 V1 明確回傳 `400`。
> - **模型探索格式**：僅對 `GET /v1/models` 與 `GET /v1/models/{id}` 的 OpenAI（`object: "list"`）與 Claude（`has_more`）回應注入授權別名。Gemini `GET /v1beta/models/{name}` 不經過 CPA response interceptor，對未註冊別名一律回傳 `404`（不會洩漏）；Codex `slug` 與 Grok 清單維持不變。
> - **內嵌 `api_key` 可見性**：CPA 經過管理金鑰驗證的 `GET /v0/management/plugins/keyring/config` 會回傳完整插件設定物件；建議優先使用 `api_key_env`，避免上游金鑰進入 `config.yaml`。

## 從原始碼建置與測試

需要 Go 1.26 以上版本與 C 編譯器（`CGO_ENABLED=1`）。

```bash
# 建置動態函式庫
CGO_ENABLED=1 go build -buildmode=c-shared -o keyring.so .

# 執行 Tier 1 單元、RPC、串流與安全回歸測試
go test -race ./...

# 執行 Tier 2 真實 CLIProxyAPI 主機整合測試（會編譯 keyring.so 與競爭插件測試夾具）
(cd integration && go test -v ./...)
```
