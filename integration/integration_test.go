package integration_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

func scopeOf(key string) string {
	h := sha256.Sum256([]byte("cli-proxy-api:caller-scope:v1\x00" + key))
	return hex.EncodeToString(h[:])
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func buildPlugin(t *testing.T, srcDir, outPath string) {
	t.Helper()
	cmd := exec.Command("go", "build", "-buildvcs=false", "-buildmode=c-shared", "-o", outPath, ".")
	cmd.Dir = srcDir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build plugin %s: %v\n%s", srcDir, err, out)
	}
}

func buildPlugins(t *testing.T) (keyringSO, rivalSO string) {
	t.Helper()
	dir := t.TempDir()
	keyringSO = filepath.Join(dir, "keyring.so")
	rivalSO = filepath.Join(dir, "rival.so")
	buildPlugin(t, "..", keyringSO)
	buildPlugin(t, "./rival", rivalSO)
	return keyringSO, rivalSO
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, b, 0o755); err != nil {
		t.Fatal(err)
	}
}

type mockUpstream struct {
	server *httptest.Server
	calls  atomic.Int32
}

func newMockUpstream(t *testing.T, tag string) *mockUpstream {
	t.Helper()
	u := &mockUpstream{}
	u.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":"chatcmpl-test","object":"chat.completion","created":1,"model":"gpt-4o","choices":[{"index":0,"message":{"role":"assistant","content":%q},"finish_reason":"stop"}]}`, tag)
	}))
	t.Cleanup(u.server.Close)
	return u
}

func startCPA(t *testing.T, cfgYAML string, plugins map[string]string) (baseURL, cfgPath string) {
	t.Helper()
	root := t.TempDir()
	authDir := filepath.Join(root, "auths")
	pluginDir := filepath.Join(root, "plugins")
	if err := os.MkdirAll(authDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, src := range plugins {
		copyFile(t, src, filepath.Join(pluginDir, name))
	}

	port := freePort(t)
	fullYAML := fmt.Sprintf("host: 127.0.0.1\nport: %d\nauth-dir: %q\n%s", port, authDir, cfgYAML)
	fullYAML = strings.ReplaceAll(fullYAML, "__PLUGIN_DIR__", pluginDir)

	cfgPath = filepath.Join(root, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(fullYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := sdkconfig.ParseConfigBytes([]byte(fullYAML))
	if err != nil {
		t.Fatalf("ParseConfigBytes: %v\n%s", err, fullYAML)
	}

	svc, err := cliproxy.NewBuilder().
		WithConfig(cfg).
		WithConfigPath(cfgPath).
		Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- svc.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-errCh:
		case <-time.After(5 * time.Second):
		}
	})

	baseURL = fmt.Sprintf("http://127.0.0.1:%d", port)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(baseURL + "/")
		if err == nil {
			_ = resp.Body.Close()
			return baseURL, cfgPath
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("CPA server did not become ready at %s", baseURL)
	return "", ""
}

func chatReq(t *testing.T, baseURL, apiKey, model string) (int, string) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{
		"model":    model,
		"messages": []map[string]string{{"role": "user", "content": "hi"}},
	})
	req, err := http.NewRequest(http.MethodPost, baseURL+"/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func modelsReq(t *testing.T, baseURL, apiKey string) (int, []string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, baseURL+"/v1/models", nil)
	if err != nil {
		t.Fatal(err)
	}
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var parsed struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	_ = json.Unmarshal(b, &parsed)
	ids := make([]string, 0, len(parsed.Data))
	for _, m := range parsed.Data {
		ids = append(ids, m.ID)
	}
	return resp.StatusCode, ids
}

func TestCoreBindingModelRulesAndModelsList(t *testing.T) {
	keyringSO, _ := buildPlugins(t)
	upA := newMockUpstream(t, "from-a")
	upB := newMockUpstream(t, "from-b")

	boundKey := "sk-client-bound"
	namedKey := "sk-client-named"
	deadKey := "sk-client-dead"

	cfgYAML := fmt.Sprintf(`
api-keys:
  - %q
  - %q
  - %q
openai-compatibility:
  - name: upstream-a
    base-url: %q
    api-key-entries:
      - api-key: sk-a
    models:
      - name: gpt-4o
      - name: gpt-4-secret
      - name: claude-3-5-sonnet
  - name: upstream-b
    base-url: %q
    api-key-entries:
      - api-key: sk-b
    models:
      - name: gpt-4o
      - name: gpt-4-secret
      - name: claude-3-5-sonnet
plugins:
  enabled: true
  dir: "__PLUGIN_DIR__"
  configs:
    keyring:
      enabled: true
      priority: 100
      keys:
        - scope: %q
          name: bound
          auths: ["openai-compatibility:upstream-a:*"]
          allow_models: ["gpt-4*"]
          deny_models: ["gpt-4-secret"]
        - scope: %q
          name: named-only
        - scope: %q
          name: dead-auth
          auths: ["nonexistent-auth"]
`, boundKey, namedKey, deadKey, upA.server.URL, upB.server.URL, scopeOf(boundKey), scopeOf(namedKey), scopeOf(deadKey))

	baseURL, _ := startCPA(t, cfgYAML, map[string]string{"keyring.so": keyringSO})

	// 1. Bound key + allowed model -> 200 OK on upstream-a only.
	code, body := chatReq(t, baseURL, boundKey, "gpt-4o")
	if code != 200 || !strings.Contains(body, "from-a") {
		t.Fatalf("bound allowed: status=%d body=%s", code, body)
	}
	if upA.calls.Load() != 1 || upB.calls.Load() != 0 {
		t.Fatalf("unexpected upstream calls: a=%d b=%d", upA.calls.Load(), upB.calls.Load())
	}

	// 2. Bound key + denied / disallowed model -> 403, 0 upstream calls.
	for _, m := range []string{"gpt-4-secret", "claude-3-5-sonnet"} {
		code, body = chatReq(t, baseURL, boundKey, m)
		if code != 403 || !strings.Contains(body, "model_not_allowed") {
			t.Fatalf("model %s: status=%d body=%s", m, code, body)
		}
	}
	if upA.calls.Load() != 1 || upB.calls.Load() != 0 {
		t.Fatalf("disallowed model hit upstream: a=%d b=%d", upA.calls.Load(), upB.calls.Load())
	}

	// 3. Bound key with no available matching auth -> 503, 0 upstream calls.
	code, body = chatReq(t, baseURL, deadKey, "gpt-4o")
	if code != 503 {
		t.Fatalf("dead auth: status=%d body=%s", code, body)
	}
	if upA.calls.Load() != 1 || upB.calls.Load() != 0 {
		t.Fatalf("dead auth hit upstream: a=%d b=%d", upA.calls.Load(), upB.calls.Load())
	}

	// 4. Name-only rule (no auths) uses CPA native routing -> 200 OK.
	code, body = chatReq(t, baseURL, namedKey, "gpt-4o")
	if code != 200 {
		t.Fatalf("named-only: status=%d body=%s", code, body)
	}

	// 5. /v1/models filtering.
	code, models := modelsReq(t, baseURL, boundKey)
	if code != 200 || len(models) != 1 || models[0] != "gpt-4o" {
		t.Fatalf("bound /v1/models: status=%d models=%v", code, models)
	}
	code, models = modelsReq(t, baseURL, namedKey)
	if code != 200 || len(models) != 3 {
		t.Fatalf("named /v1/models: status=%d models=%v", code, models)
	}
}

func TestMissingCallerScopeFailClosed(t *testing.T) {
	keyringSO, _ := buildPlugins(t)
	upA := newMockUpstream(t, "from-a")

	// No api-keys configured => requests arrive without caller_scope.
	cfgYAML := fmt.Sprintf(`
openai-compatibility:
  - name: upstream-a
    base-url: %q
    api-key-entries:
      - api-key: sk-a
    models:
      - name: gpt-4o
plugins:
  enabled: true
  dir: "__PLUGIN_DIR__"
  configs:
    keyring:
      enabled: true
      priority: 100
      keys:
        - scope: %q
          auths: ["openai-compatibility:upstream-a:*"]
          allow_models: ["gpt-4o"]
`, upA.server.URL, scopeOf("some-key"))

	baseURL, _ := startCPA(t, cfgYAML, map[string]string{"keyring.so": keyringSO})

	code, body := chatReq(t, baseURL, "", "gpt-4o")
	if code != 401 || !strings.Contains(body, "missing_caller_scope") {
		t.Fatalf("missing caller_scope: status=%d body=%s", code, body)
	}
	if upA.calls.Load() != 0 {
		t.Fatalf("missing caller_scope reached upstream %d times", upA.calls.Load())
	}
}

func TestCompetingAndBypassedSchedulerInterceptedAfterAuth(t *testing.T) {
	keyringSO, rivalSO := buildPlugins(t)
	upA := newMockUpstream(t, "from-a")
	upB := newMockUpstream(t, "from-b")
	boundKey := "sk-client-bound"

	for _, tc := range []struct {
		name        string
		rivalTarget string
		includeA    bool
	}{
		{name: "competing_scheduler_picks_unauthorized", rivalTarget: "upstream-b", includeA: true},
		{name: "bypassed_scheduler_delegates_to_builtin", rivalTarget: "delegate:round-robin", includeA: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upA.calls.Store(0)
			upB.calls.Store(0)

			var upstreams string
			if tc.includeA {
				upstreams = fmt.Sprintf(`
  - name: upstream-a
    base-url: %q
    api-key-entries:
      - api-key: sk-a
    models:
      - name: gpt-4o`, upA.server.URL)
			}
			upstreams += fmt.Sprintf(`
  - name: upstream-b
    base-url: %q
    api-key-entries:
      - api-key: sk-b
    models:
      - name: gpt-4o`, upB.server.URL)

			cfgYAML := fmt.Sprintf(`
api-keys:
  - %q
openai-compatibility:%s
plugins:
  enabled: true
  dir: "__PLUGIN_DIR__"
  configs:
    rival:
      enabled: true
      priority: 999
      target: %q
    keyring:
      enabled: true
      priority: 100
      keys:
        - scope: %q
          auths: ["openai-compatibility:upstream-a:*"]
`, boundKey, upstreams, tc.rivalTarget, scopeOf(boundKey))

			baseURL, _ := startCPA(t, cfgYAML, map[string]string{
				"keyring.so": keyringSO,
				"rival.so":   rivalSO,
			})

			code, body := chatReq(t, baseURL, boundKey, "gpt-4o")
			if code != 403 || !strings.Contains(body, "auth_not_allowed") {
				t.Fatalf("expected 403 auth_not_allowed, got status=%d body=%s", code, body)
			}
			if upA.calls.Load() != 0 || upB.calls.Load() != 0 {
				t.Fatalf("unauthorized request reached upstream: a=%d b=%d", upA.calls.Load(), upB.calls.Load())
			}
		})
	}
}

func TestPluginDisabledAndInvalidReconfigure(t *testing.T) {
	keyringSO, _ := buildPlugins(t)
	upA := newMockUpstream(t, "from-a")
	boundKey := "sk-client-bound"

	t.Run("disabled_plugin_falls_back_to_native", func(t *testing.T) {
		cfgYAML := fmt.Sprintf(`
api-keys:
  - %q
openai-compatibility:
  - name: upstream-a
    base-url: %q
    api-key-entries:
      - api-key: sk-a
    models:
      - name: claude-3-5-sonnet
plugins:
  enabled: true
  dir: "__PLUGIN_DIR__"
  configs:
    keyring:
      enabled: false
      keys:
        - scope: %q
          allow_models: ["gpt-4o"]
`, boundKey, upA.server.URL, scopeOf(boundKey))

		baseURL, _ := startCPA(t, cfgYAML, map[string]string{"keyring.so": keyringSO})
		code, _ := chatReq(t, baseURL, boundKey, "claude-3-5-sonnet")
		if code != 200 {
			t.Fatalf("disabled plugin should not block, got status=%d", code)
		}
	})

	t.Run("invalid_reconfigure_keeps_previous_rules", func(t *testing.T) {
		upA.calls.Store(0)
		validYAML := fmt.Sprintf(`
api-keys:
  - %q
openai-compatibility:
  - name: upstream-a
    base-url: %q
    api-key-entries:
      - api-key: sk-a
    models:
      - name: gpt-4o
      - name: claude-3-5-sonnet
plugins:
  enabled: true
  dir: "__PLUGIN_DIR__"
  configs:
    keyring:
      enabled: true
      keys:
        - scope: %q
          allow_models: ["gpt-4o"]
`, boundKey, upA.server.URL, scopeOf(boundKey))

		baseURL, cfgPath := startCPA(t, validYAML, map[string]string{"keyring.so": keyringSO})
		if code, _ := chatReq(t, baseURL, boundKey, "claude-3-5-sonnet"); code != 403 {
			t.Fatalf("initial rule should reject with 403, got %d", code)
		}

		// Overwrite config.yaml with an invalid keyring scope to trigger reconfigure failure.
		orig, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		invalid := strings.Replace(string(orig), scopeOf(boundKey), "invalid-scope", 1)
		if err := os.WriteFile(cfgPath, []byte(invalid), 0o600); err != nil {
			t.Fatal(err)
		}
		// Give watcher a moment to attempt reload, then verify old rule still enforces 403.
		time.Sleep(400 * time.Millisecond)
		if code, body := chatReq(t, baseURL, boundKey, "claude-3-5-sonnet"); code != 403 {
			t.Fatalf("old rule should remain active after invalid reconfigure, got %d body=%s", code, body)
		}
		if upA.calls.Load() != 0 {
			t.Fatalf("disallowed model reached upstream %d times", upA.calls.Load())
		}
	})
}