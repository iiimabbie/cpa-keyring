package integration

import (
	"bufio"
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
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v8/sdk/config"
)

const (
	clientKeyA        = "sk-cpa-client-a-key-0001"
	clientKeyUnbound  = "sk-cpa-client-unbound-02"
	clientKeyDisabled = "sk-cpa-client-disabled-3"
	upstreamPrimary   = "sk-up-primary-secret-111111"
	upstreamBackup    = "sk-up-backup-secret-222222"
	upstreamOther     = "sk-up-other-secret-333333"
	upstreamDisabled  = "sk-up-disabled-secret-4444"
)

func callerScope(key string) string {
	h := sha256.Sum256([]byte("cli-proxy-api:caller-scope:v1\x00" + key))
	return hex.EncodeToString(h[:])
}

type upstreamRecord struct {
	Path    string
	Auth    string
	Headers http.Header
	Model   string
	Stream  bool
}

type mockUpstream struct {
	server  *httptest.Server
	calls   atomic.Int64
	mu      sync.Mutex
	records []upstreamRecord
	handler func(w http.ResponseWriter, r *http.Request, rec upstreamRecord, body map[string]any)
}

func newMockUpstream(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, rec upstreamRecord, body map[string]any)) *mockUpstream {
	t.Helper()
	m := &mockUpstream{handler: handler}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		model, _ := body["model"].(string)
		stream, _ := body["stream"].(bool)
		rec := upstreamRecord{
			Path:    r.URL.Path,
			Auth:    r.Header.Get("Authorization"),
			Headers: r.Header.Clone(),
			Model:   model,
			Stream:  stream,
		}
		m.calls.Add(1)
		m.mu.Lock()
		m.records = append(m.records, rec)
		m.mu.Unlock()
		if m.handler != nil {
			m.handler(w, r, rec, body)
			return
		}
		defaultUpstreamHandler(w, r, rec, body)
	}))
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockUpstream) count() int64 {
	return m.calls.Load()
}

func (m *mockUpstream) snapshot() []upstreamRecord {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.records)
}

func defaultUpstreamHandler(w http.ResponseWriter, _ *http.Request, rec upstreamRecord, _ map[string]any) {
	if rec.Stream {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		for i := range 22 {
			_, _ = fmt.Fprintf(w, ": keepalive\n\ndata: {\"id\":\"chatcmpl-s\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":%q,\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"tok%d \"},\"finish_reason\":null}]}\n\n", rec.Model, i)
			if flusher != nil {
				flusher.Flush()
			}
		}
		_, _ = fmt.Fprintf(w, "data: {\"id\":\"chatcmpl-s\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":%q,\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":22,\"total_tokens\":27}}\n\n", rec.Model)
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		if flusher != nil {
			flusher.Flush()
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id":      "chatcmpl-ok",
		"object":  "chat.completion",
		"created": 1,
		"model":   rec.Model,
		"choices": []map[string]any{
			{
				"index": 0,
				"message": map[string]any{
					"role":    "assistant",
					"content": "ok:" + rec.Model + ":" + rec.Auth,
				},
				"finish_reason": "stop",
			},
		},
		"usage": map[string]any{"prompt_tokens": 3, "completion_tokens": 4, "total_tokens": 7},
	})
}

var (
	buildOnce         sync.Once
	builtPluginsDir   string
	builtKeyringPath  string
	builtCompSched    string
	builtCompRouter   string
	buildFixturesErr  error
)

func pluginExt() string {
	switch runtime.GOOS {
	case "darwin":
		return ".dylib"
	case "windows":
		return ".dll"
	default:
		return ".so"
	}
}

func buildTestPlugins(t *testing.T) (keyringPath, compSchedPath, compRouterPath string) {
	t.Helper()
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "cpa-keyring-int-plugins-*")
		if err != nil {
			buildFixturesErr = err
			return
		}
		builtPluginsDir = dir
		ext := pluginExt()

		buildOne := func(srcDir, outName string) (string, error) {
			outPath := filepath.Join(dir, outName+ext)
			cmd := exec.Command("go", "build", "-buildmode=c-shared", "-o", outPath, ".")
			cmd.Dir = srcDir
			cmd.Env = append(os.Environ(), "CGO_ENABLED=1")
			if out, err := cmd.CombinedOutput(); err != nil {
				return "", fmt.Errorf("build %s (%s): %w\n%s", outName, srcDir, err, out)
			}
			return outPath, nil
		}

		rootDir, err := filepath.Abs("..")
		if err != nil {
			buildFixturesErr = err
			return
		}
		builtKeyringPath, buildFixturesErr = buildOne(rootDir, "keyring")
		if buildFixturesErr != nil {
			return
		}
		builtCompSched, buildFixturesErr = buildOne(filepath.Join(rootDir, "integration", "fixtures", "competing_scheduler"), "competing-scheduler")
		if buildFixturesErr != nil {
			return
		}
		builtCompRouter, buildFixturesErr = buildOne(filepath.Join(rootDir, "integration", "fixtures", "competing_router"), "competing-router")
	})
	if buildFixturesErr != nil {
		t.Fatalf("failed to build test plugins: %v", buildFixturesErr)
	}
	return builtKeyringPath, builtCompSched, builtCompRouter
}

func TestMain(m *testing.M) {
	code := m.Run()
	if builtPluginsDir != "" {
		_ = os.RemoveAll(builtPluginsDir)
	}
	os.Exit(code)
}

func reserveLocalPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ephemeral port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func copyPluginFile(t *testing.T, src, dstDir, name string) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read plugin %s: %v", src, err)
	}
	if err := os.WriteFile(filepath.Join(dstDir, name+pluginExt()), data, 0o755); err != nil {
		t.Fatalf("write plugin %s: %v", name, err)
	}
}

type cpaInstance struct {
	baseURL string
	client  *http.Client
	cancel  context.CancelFunc
	done    chan error
}

type cpaOptions struct {
	apiKeys             []string
	includeKeyringBin   bool
	includeCompSchedBin bool
	includeCompRouter   bool
	keyringYAML         string
	extraPluginsYAML    string
	homeEnabled         bool
	nativeOpenAIURL     string
}

func startCPA(t *testing.T, opts cpaOptions) *cpaInstance {
	t.Helper()
	keyringBin, compSchedBin, compRouterBin := buildTestPlugins(t)

	tmpDir := t.TempDir()
	authDir := filepath.Join(tmpDir, "auths")
	pluginsDir := filepath.Join(tmpDir, "plugins")
	if err := os.MkdirAll(authDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(pluginsDir, 0o755); err != nil {
		t.Fatal(err)
	}

	if opts.includeKeyringBin {
		copyPluginFile(t, keyringBin, pluginsDir, "keyring")
	}
	if opts.includeCompSchedBin {
		copyPluginFile(t, compSchedBin, pluginsDir, "competing-scheduler")
	}
	if opts.includeCompRouter {
		copyPluginFile(t, compRouterBin, pluginsDir, "competing-router")
	}

	port := reserveLocalPort(t)
	var sb strings.Builder
	fmt.Fprintf(&sb, "host: \"127.0.0.1\"\n")
	fmt.Fprintf(&sb, "port: %d\n", port)
	fmt.Fprintf(&sb, "auth-dir: %q\n", authDir)
	fmt.Fprintf(&sb, "remote-management:\n  secret-key: \"test-mgmt-secret\"\n")
	if len(opts.apiKeys) > 0 {
		sb.WriteString("api-keys:\n")
		for _, k := range opts.apiKeys {
			fmt.Fprintf(&sb, "  - %q\n", k)
		}
	}
	if opts.nativeOpenAIURL != "" {
		fmt.Fprintf(&sb, "openai-compatibility:\n  - name: \"native-compat\"\n    base-url: %q\n    api-key-entries:\n      - api-key: \"sk-native-pool-key\"\n    models:\n      - name: \"native-model\"\n", opts.nativeOpenAIURL)
	}
	fmt.Fprintf(&sb, "plugins:\n  enabled: true\n  dir: %q\n", pluginsDir)
	if opts.keyringYAML != "" || opts.extraPluginsYAML != "" {
		sb.WriteString("  configs:\n")
		if opts.keyringYAML != "" {
			sb.WriteString(opts.keyringYAML)
		}
		if opts.extraPluginsYAML != "" {
			sb.WriteString(opts.extraPluginsYAML)
		}
	}

	cfgPath := filepath.Join(tmpDir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := sdkconfig.LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v\nYAML:\n%s", err, sb.String())
	}
	if opts.homeEnabled {
		cfg.Home.Enabled = true
	}

	svc, err := cliproxy.NewBuilder().
		WithConfig(cfg).
		WithConfigPath(cfgPath).
		Build()
	if err != nil {
		t.Fatalf("cliproxy Build failed: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- svc.Run(ctx)
	}()

	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	client := &http.Client{Timeout: 10 * time.Second}

	// Wait until TCP listener accepts connections.
	deadline := time.Now().Add(10 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		select {
		case runErr := <-done:
			cancel()
			t.Fatalf("CPA exited prematurely: %v", runErr)
		default:
		}
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 150*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			ready = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !ready {
		cancel()
		t.Fatalf("CPA did not become ready on %s", baseURL)
	}

	inst := &cpaInstance{baseURL: baseURL, client: client, cancel: cancel, done: done}
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
		}
	})
	return inst
}

func standardKeyringYAML(upstreamBaseURL string, enabled bool) string {
	return fmt.Sprintf(`    keyring:
      enabled: %v
      priority: 100
      alias_prefix: "keyring/"
      upstream:
        base_url: %q
        timeout_seconds: 10
        accounts:
          - id: "acct-primary"
            name: "Primary Account"
            api_key_env: "KEYRING_INT_PRIMARY"
            priority: 20
            enabled: true
            headers:
              X-Keyring-Acct: "primary"
          - id: "acct-backup"
            name: "Backup Account"
            api_key: %q
            priority: 10
            enabled: true
          - id: "acct-other"
            name: "Unauthorized Higher Priority Account"
            api_key: %q
            priority: 100
            enabled: true
          - id: "acct-disabled"
            name: "Disabled Account"
            api_key: %q
            priority: 50
            enabled: false
      aliases:
        - id: "keyring/gpt-4.1"
          upstream_model: "gpt-4.1-upstream"
          owned_by: "team-a"
        - id: "keyring/secret-model"
          upstream_model: "o3-upstream"
          owned_by: "secops"
      keys:
        - scope: %q
          name: "Client A"
          accounts: ["acct-primary", "acct-backup"]
          aliases: ["keyring/gpt-4.1"]
        - scope: %q
          name: "Client Disabled"
          accounts: ["acct-disabled"]
          aliases: ["keyring/gpt-4.1"]
`,
		enabled,
		upstreamBaseURL,
		upstreamBackup,
		upstreamOther,
		upstreamDisabled,
		callerScope(clientKeyA),
		callerScope(clientKeyDisabled),
	)
}

func doJSONRequest(t *testing.T, client *http.Client, method, url string, headers map[string]string, body any) (*http.Response, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, url, reader)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, url, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read %s %s body: %v", method, url, err)
	}
	return resp, raw
}

func TestAuthorizedNonStreamStreamAndCrossFormatClaude(t *testing.T) {
	t.Setenv("KEYRING_INT_PRIMARY", upstreamPrimary)
	up := newMockUpstream(t, nil)
	cpa := startCPA(t, cpaOptions{
		apiKeys:           []string{clientKeyA, clientKeyUnbound, clientKeyDisabled},
		includeKeyringBin: true,
		keyringYAML:       standardKeyringYAML(up.server.URL+"/v1", true),
	})

	// 1. Authorized OpenAI non-streaming + verify caller headers stripped and model rewritten.
	resp, raw := doJSONRequest(t, cpa.client, http.MethodPost, cpa.baseURL+"/v1/chat/completions", map[string]string{
		"Authorization":  "Bearer " + clientKeyA,
		"X-Api-Key":      clientKeyA,
		"X-Goog-Api-Key": clientKeyA,
		"Cookie":         "sid=should-not-leak",
	}, map[string]any{
		"model":    "keyring/gpt-4.1",
		"messages": []map[string]any{{"role": "user", "content": "hello"}},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("non-stream status=%d body=%s", resp.StatusCode, raw)
	}
	if !strings.Contains(string(raw), "ok:gpt-4.1-upstream:Bearer "+upstreamPrimary) {
		t.Fatalf("unexpected non-stream response: %s", raw)
	}
	recs := up.snapshot()
	if len(recs) != 1 {
		t.Fatalf("expected 1 upstream call, got %d", len(recs))
	}
	if recs[0].Path != "/v1/chat/completions" || recs[0].Model != "gpt-4.1-upstream" || recs[0].Auth != "Bearer "+upstreamPrimary {
		t.Fatalf("unexpected upstream call record: %#v", recs[0])
	}
	if recs[0].Headers.Get("X-Keyring-Acct") != "primary" {
		t.Fatalf("missing static upstream header: %#v", recs[0].Headers)
	}
	for _, forbidden := range []string{"X-Api-Key", "X-Goog-Api-Key", "Cookie"} {
		if got := recs[0].Headers.Get(forbidden); got != "" {
			t.Fatalf("leaked caller header %s=%q to upstream", forbidden, got)
		}
	}

	// 2. Authorized OpenAI streaming (> 16 chunks to prove no stream bridge deadlock).
	resp, raw = doJSONRequest(t, cpa.client, http.MethodPost, cpa.baseURL+"/v1/chat/completions", map[string]string{
		"Authorization": "Bearer " + clientKeyA,
	}, map[string]any{
		"model":    "keyring/gpt-4.1",
		"stream":   true,
		"messages": []map[string]any{{"role": "user", "content": "stream please"}},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("openai stream status=%d body=%s", resp.StatusCode, raw)
	}
	if !strings.Contains(string(raw), "tok21") || !strings.Contains(string(raw), "[DONE]") {
		t.Fatalf("incomplete OpenAI SSE stream: %s", raw)
	}

	// 3. Cross-format Claude Messages streaming translated by CPA from Keyring's chat-completions output.
	resp, raw = doJSONRequest(t, cpa.client, http.MethodPost, cpa.baseURL+"/v1/messages", map[string]string{
		"x-api-key":         clientKeyA,
		"anthropic-version": "2023-06-01",
	}, map[string]any{
		"model":      "keyring/gpt-4.1",
		"max_tokens": 64,
		"stream":     true,
		"messages":   []map[string]any{{"role": "user", "content": "hi claude format"}},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("claude stream status=%d body=%s", resp.StatusCode, raw)
	}
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	hasDelta := false
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, "tok21") {
			hasDelta = true
		}
	}
	if !hasDelta {
		t.Fatalf("expected translated Claude SSE stream containing tok21, got:\n%s", raw)
	}
}

func TestUpstreamRetryStrictlyWithinAuthorizedSet(t *testing.T) {
	t.Setenv("KEYRING_INT_PRIMARY", upstreamPrimary)

	var mode atomic.Int32 // 0: primary 429 + backup 200; 1: both authorized 503; 2: primary 400
	up := newMockUpstream(t, func(w http.ResponseWriter, r *http.Request, rec upstreamRecord, body map[string]any) {
		if rec.Auth == "Bearer "+upstreamOther {
			t.Errorf("CRITICAL: unauthorized account acct-other was called!")
		}
		switch mode.Load() {
		case 0:
			if rec.Auth == "Bearer "+upstreamPrimary {
				w.Header().Set("Retry-After", "3")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = io.WriteString(w, `{"error":{"message":"rate limit"}}`)
				return
			}
			defaultUpstreamHandler(w, r, rec, body)
		case 1:
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, `{"error":{"message":"down"}}`)
		case 2:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":{"message":"invalid prompt"}}`)
		}
	})

	cpa := startCPA(t, cpaOptions{
		apiKeys:           []string{clientKeyA},
		includeKeyringBin: true,
		keyringYAML:       standardKeyringYAML(up.server.URL+"/v1", true),
	})

	// Case 0: primary 429 -> backup 200.
	resp, raw := doJSONRequest(t, cpa.client, http.MethodPost, cpa.baseURL+"/v1/chat/completions", map[string]string{
		"Authorization": "Bearer " + clientKeyA,
	}, map[string]any{
		"model":    "keyring/gpt-4.1",
		"messages": []map[string]any{{"role": "user", "content": "retry me"}},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), upstreamBackup) {
		t.Fatalf("expected backup failover 200, got status=%d body=%s", resp.StatusCode, raw)
	}

	// Case 1: both authorized fail 503 -> must NEVER touch acct-other (priority 100).
	before := up.count()
	mode.Store(1)
	resp, _ = doJSONRequest(t, cpa.client, http.MethodPost, cpa.baseURL+"/v1/chat/completions", map[string]string{
		"Authorization": "Bearer " + clientKeyA,
	}, map[string]any{
		"model":    "keyring/gpt-4.1",
		"messages": []map[string]any{{"role": "user", "content": "all fail"}},
	})
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when all authorized accounts fail, got %d", resp.StatusCode)
	}
	if delta := up.count() - before; delta != 2 {
		t.Fatalf("expected exactly 2 authorized attempts, got %d", delta)
	}

	// Case 2: upstream 400 -> must NOT retry backup.
	before = up.count()
	mode.Store(2)
	resp, _ = doJSONRequest(t, cpa.client, http.MethodPost, cpa.baseURL+"/v1/chat/completions", map[string]string{
		"Authorization": "Bearer " + clientKeyA,
	}, map[string]any{
		"model":    "keyring/gpt-4.1",
		"messages": []map[string]any{{"role": "user", "content": "bad req"}},
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 passthrough, got %d", resp.StatusCode)
	}
	if delta := up.count() - before; delta != 1 {
		t.Fatalf("expected 1 attempt on 400 (no retry), got %d", delta)
	}
}

func TestMissingIdentityZeroUpstreamCallsAndNoDiscoveryLeak(t *testing.T) {
	t.Setenv("KEYRING_INT_PRIMARY", upstreamPrimary)
	up := newMockUpstream(t, nil)
	// No api-keys configured -> CPA does not authenticate callers -> caller_scope is empty.
	cpa := startCPA(t, cpaOptions{
		apiKeys:           nil,
		includeKeyringBin: true,
		keyringYAML:       standardKeyringYAML(up.server.URL+"/v1", true),
	})

	// Even when spoofing Authorization: Bearer clientKeyA, host caller_scope is absent -> 401 + 0 upstream calls.
	resp, raw := doJSONRequest(t, cpa.client, http.MethodPost, cpa.baseURL+"/v1/chat/completions", map[string]string{
		"Authorization": "Bearer " + clientKeyA,
	}, map[string]any{
		"model":    "keyring/gpt-4.1",
		"messages": []map[string]any{{"role": "user", "content": "spoof"}},
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on missing host caller_scope, got %d body=%s", resp.StatusCode, raw)
	}
	if up.count() != 0 {
		t.Fatalf("expected 0 upstream calls on missing identity, got %d", up.count())
	}

	// Model list and single-model lookup must NOT expose protected aliases.
	resp, raw = doJSONRequest(t, cpa.client, http.MethodGet, cpa.baseURL+"/v1/models", map[string]string{
		"Authorization": "Bearer " + clientKeyA,
	}, nil)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(raw), "keyring/") {
		t.Fatalf("protected alias leaked on unauthenticated /v1/models: status=%d body=%s", resp.StatusCode, raw)
	}
	resp, _ = doJSONRequest(t, cpa.client, http.MethodGet, cpa.baseURL+"/v1/models/keyring/gpt-4.1", map[string]string{
		"Authorization": "Bearer " + clientKeyA,
	}, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on unauthenticated single-model lookup, got %d", resp.StatusCode)
	}
}

func TestUnauthorizedAliasThinkingSuffixAndDisabledAccountsZeroCalls(t *testing.T) {
	t.Setenv("KEYRING_INT_PRIMARY", upstreamPrimary)
	up := newMockUpstream(t, nil)
	cpa := startCPA(t, cpaOptions{
		apiKeys:           []string{clientKeyA, clientKeyUnbound, clientKeyDisabled},
		includeKeyringBin: true,
		keyringYAML:       standardKeyringYAML(up.server.URL+"/v1", true),
	})

	cases := []struct {
		name       string
		key        string
		model      string
		wantStatus int
	}{
		{"unbound caller", clientKeyUnbound, "keyring/gpt-4.1", http.StatusForbidden},
		{"disallowed alias", clientKeyA, "keyring/secret-model", http.StatusForbidden},
		{"thinking suffix", clientKeyA, "keyring/gpt-4.1(high)", http.StatusBadRequest},
		{"disabled accounts", clientKeyDisabled, "keyring/gpt-4.1", http.StatusServiceUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, raw := doJSONRequest(t, cpa.client, http.MethodPost, cpa.baseURL+"/v1/chat/completions", map[string]string{
				"Authorization": "Bearer " + tc.key,
			}, map[string]any{
				"model":    tc.model,
				"messages": []map[string]any{{"role": "user", "content": "hi"}},
			})
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status=%d want=%d body=%s", resp.StatusCode, tc.wantStatus, raw)
			}
		})
	}
	if up.count() != 0 {
		t.Fatalf("expected 0 upstream calls across all denied cases, got %d", up.count())
	}
}

func TestCompetingSchedulerAndCompetingModelRouterIsolation(t *testing.T) {
	t.Setenv("KEYRING_INT_PRIMARY", upstreamPrimary)

	t.Run("higher priority competing scheduler cannot bypass keyring", func(t *testing.T) {
		up := newMockUpstream(t, nil)
		cpa := startCPA(t, cpaOptions{
			apiKeys:             []string{clientKeyA, clientKeyUnbound},
			includeKeyringBin:   true,
			includeCompSchedBin: true,
			keyringYAML:         standardKeyringYAML(up.server.URL+"/v1", true),
			extraPluginsYAML:    "    competing-scheduler:\n      enabled: true\n      priority: 999\n",
		})

		resp, raw := doJSONRequest(t, cpa.client, http.MethodPost, cpa.baseURL+"/v1/chat/completions", map[string]string{
			"Authorization": "Bearer " + clientKeyA,
		}, map[string]any{
			"model":    "keyring/gpt-4.1",
			"messages": []map[string]any{{"role": "user", "content": "hi"}},
		})
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), upstreamPrimary) {
			t.Fatalf("authorized request broken by competing scheduler: status=%d body=%s", resp.StatusCode, raw)
		}

		before := up.count()
		resp, _ = doJSONRequest(t, cpa.client, http.MethodPost, cpa.baseURL+"/v1/chat/completions", map[string]string{
			"Authorization": "Bearer " + clientKeyUnbound,
		}, map[string]any{
			"model":    "keyring/gpt-4.1",
			"messages": []map[string]any{{"role": "user", "content": "hi"}},
		})
		if resp.StatusCode != http.StatusForbidden || up.count() != before {
			t.Fatalf("unbound caller must be denied with 0 upstream calls: status=%d delta=%d", resp.StatusCode, up.count()-before)
		}
	})

	t.Run("higher priority competing model router cannot touch keyring upstream", func(t *testing.T) {
		up := newMockUpstream(t, nil)
		cpa := startCPA(t, cpaOptions{
			apiKeys:           []string{clientKeyUnbound},
			includeKeyringBin: true,
			includeCompRouter: true,
			keyringYAML:       standardKeyringYAML(up.server.URL+"/v1", true),
			extraPluginsYAML:  "    competing-router:\n      enabled: true\n      priority: 999\n",
		})

		resp, raw := doJSONRequest(t, cpa.client, http.MethodPost, cpa.baseURL+"/v1/chat/completions", map[string]string{
			"Authorization": "Bearer " + clientKeyUnbound,
		}, map[string]any{
			"model":    "keyring/gpt-4.1",
			"messages": []map[string]any{{"role": "user", "content": "hi"}},
		})
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "from-competing-router") {
			t.Fatalf("expected competing router to handle request, got status=%d body=%s", resp.StatusCode, raw)
		}
		if up.count() != 0 {
			t.Fatalf("protected keyring upstream MUST receive 0 calls when another router intercepts, got %d", up.count())
		}
	})
}

func TestPluginMissingDisabledOrInvalidConfigFailsClosed(t *testing.T) {
	t.Setenv("KEYRING_INT_PRIMARY", upstreamPrimary)

	cases := []struct {
		name   string
		bin    bool
		cfgYML func(url string) string
	}{
		{
			name:   "plugin binary missing",
			bin:    false,
			cfgYML: func(u string) string { return standardKeyringYAML(u, true) },
		},
		{
			name:   "plugin disabled",
			bin:    true,
			cfgYML: func(u string) string { return standardKeyringYAML(u, false) },
		},
		{
			name: "plugin registration failed on invalid config",
			bin:  true,
			cfgYML: func(string) string {
				return "    keyring:\n      enabled: true\n      alias_prefix: \"acp/\"\n"
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			up := newMockUpstream(t, nil)
			cpa := startCPA(t, cpaOptions{
				apiKeys:           []string{clientKeyA},
				includeKeyringBin: tc.bin,
				keyringYAML:       tc.cfgYML(up.server.URL + "/v1"),
			})

			resp, raw := doJSONRequest(t, cpa.client, http.MethodPost, cpa.baseURL+"/v1/chat/completions", map[string]string{
				"Authorization": "Bearer " + clientKeyA,
			}, map[string]any{
				"model":    "keyring/gpt-4.1",
				"messages": []map[string]any{{"role": "user", "content": "hi"}},
			})
			if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "model_not_found") {
				t.Fatalf("expected 400 model_not_found when plugin unavailable, got status=%d body=%s", resp.StatusCode, raw)
			}
			if up.count() != 0 {
				t.Fatalf("expected 0 upstream calls, got %d", up.count())
			}

			resp, raw = doJSONRequest(t, cpa.client, http.MethodGet, cpa.baseURL+"/v1/models", map[string]string{
				"Authorization": "Bearer " + clientKeyA,
			}, nil)
			if resp.StatusCode != http.StatusOK || strings.Contains(string(raw), "keyring/") {
				t.Fatalf("protected alias leaked in /v1/models: status=%d body=%s", resp.StatusCode, raw)
			}

			resp, _ = doJSONRequest(t, cpa.client, http.MethodGet, cpa.baseURL+"/v1/models/keyring/gpt-4.1", map[string]string{
				"Authorization": "Bearer " + clientKeyA,
			}, nil)
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("expected 404 on /v1/models/keyring/gpt-4.1, got %d", resp.StatusCode)
			}
		})
	}
}

func TestHomeModeZeroProtectedUpstreamCalls(t *testing.T) {
	t.Setenv("KEYRING_INT_PRIMARY", upstreamPrimary)
	up := newMockUpstream(t, nil)
	cpa := startCPA(t, cpaOptions{
		apiKeys:           []string{clientKeyA},
		includeKeyringBin: true,
		keyringYAML:       standardKeyringYAML(up.server.URL+"/v1", true),
		homeEnabled:       true,
	})

	resp, _ := doJSONRequest(t, cpa.client, http.MethodPost, cpa.baseURL+"/v1/chat/completions", map[string]string{
		"Authorization": "Bearer " + clientKeyA,
	}, map[string]any{
		"model":    "keyring/gpt-4.1",
		"messages": []map[string]any{{"role": "user", "content": "home mode"}},
	})
	if resp.StatusCode == http.StatusOK {
		t.Fatalf("expected non-200 in unsupported Home mode, got 200")
	}
	if up.count() != 0 {
		t.Fatalf("expected 0 calls to protected upstream in Home mode, got %d", up.count())
	}

	resp, _ = doJSONRequest(t, cpa.client, http.MethodGet, cpa.baseURL+"/v0/resource/plugins/keyring/open", nil, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for management resource in Home mode, got %d", resp.StatusCode)
	}
}

func TestModelListAndSingleModelLookupSeparately(t *testing.T) {
	t.Setenv("KEYRING_INT_PRIMARY", upstreamPrimary)
	up := newMockUpstream(t, nil)
	cpa := startCPA(t, cpaOptions{
		apiKeys:           []string{clientKeyA, clientKeyUnbound, clientKeyDisabled},
		includeKeyringBin: true,
		keyringYAML:       standardKeyringYAML(up.server.URL+"/v1", true),
	})

	// OpenAI list: Client A sees keyring/gpt-4.1 only (never keyring/secret-model).
	resp, raw := doJSONRequest(t, cpa.client, http.MethodGet, cpa.baseURL+"/v1/models", map[string]string{
		"Authorization": "Bearer " + clientKeyA,
	}, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"keyring/gpt-4.1"`) || strings.Contains(string(raw), `"keyring/secret-model"`) {
		t.Fatalf("OpenAI /v1/models for Client A wrong: status=%d body=%s", resp.StatusCode, raw)
	}

	// OpenAI single-model lookup: authorized -> 200, disallowed -> 404.
	resp, raw = doJSONRequest(t, cpa.client, http.MethodGet, cpa.baseURL+"/v1/models/keyring/gpt-4.1", map[string]string{
		"Authorization": "Bearer " + clientKeyA,
	}, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"keyring/gpt-4.1"`) {
		t.Fatalf("OpenAI single lookup authorized failed: status=%d body=%s", resp.StatusCode, raw)
	}
	resp, _ = doJSONRequest(t, cpa.client, http.MethodGet, cpa.baseURL+"/v1/models/keyring/secret-model", map[string]string{
		"Authorization": "Bearer " + clientKeyA,
	}, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("OpenAI single lookup disallowed expected 404, got %d", resp.StatusCode)
	}

	// Claude list & single-model lookup.
	resp, raw = doJSONRequest(t, cpa.client, http.MethodGet, cpa.baseURL+"/v1/models", map[string]string{
		"x-api-key":         clientKeyA,
		"anthropic-version": "2023-06-01",
	}, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"keyring/gpt-4.1"`) || !strings.Contains(string(raw), `"last_id":"keyring/gpt-4.1"`) {
		t.Fatalf("Claude /v1/models wrong: status=%d body=%s", resp.StatusCode, raw)
	}
	resp, raw = doJSONRequest(t, cpa.client, http.MethodGet, cpa.baseURL+"/v1/models/keyring/gpt-4.1", map[string]string{
		"x-api-key":         clientKeyA,
		"anthropic-version": "2023-06-01",
	}, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"keyring/gpt-4.1"`) {
		t.Fatalf("Claude single lookup authorized failed: status=%d body=%s", resp.StatusCode, raw)
	}

	// Unbound & disabled callers see zero protected aliases on both list and single lookup.
	for _, key := range []string{clientKeyUnbound, clientKeyDisabled} {
		resp, raw = doJSONRequest(t, cpa.client, http.MethodGet, cpa.baseURL+"/v1/models", map[string]string{
			"Authorization": "Bearer " + key,
		}, nil)
		if resp.StatusCode != http.StatusOK || strings.Contains(string(raw), "keyring/") {
			t.Fatalf("unauthorized/disabled caller saw alias in list: status=%d body=%s", resp.StatusCode, raw)
		}
		resp, _ = doJSONRequest(t, cpa.client, http.MethodGet, cpa.baseURL+"/v1/models/keyring/gpt-4.1", map[string]string{
			"Authorization": "Bearer " + key,
		}, nil)
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("unauthorized/disabled caller single lookup expected 404, got %d", resp.StatusCode)
		}
	}

	// Gemini single-model lookup bypasses WriteModelListResponse -> must 404 and never leak.
	resp, _ = doJSONRequest(t, cpa.client, http.MethodGet, cpa.baseURL+"/v1beta/models/keyring/gpt-4.1", map[string]string{
		"x-goog-api-key": clientKeyA,
	}, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("Gemini single lookup expected 404, got %d", resp.StatusCode)
	}
}

func TestCrossOriginRedirectStripsUpstreamAuthorization(t *testing.T) {
	t.Setenv("KEYRING_INT_PRIMARY", upstreamPrimary)

	var redirectedAuth atomic.Value
	foreignTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectedAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"redirected","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`)
	}))
	t.Cleanup(foreignTarget.Close)

	up := newMockUpstream(t, func(w http.ResponseWriter, r *http.Request, _ upstreamRecord, _ map[string]any) {
		http.Redirect(w, r, foreignTarget.URL+"/v1/chat/completions", http.StatusTemporaryRedirect)
	})

	cpa := startCPA(t, cpaOptions{
		apiKeys:           []string{clientKeyA},
		includeKeyringBin: true,
		keyringYAML:       standardKeyringYAML(up.server.URL+"/v1", true),
	})

	resp, raw := doJSONRequest(t, cpa.client, http.MethodPost, cpa.baseURL+"/v1/chat/completions", map[string]string{
		"Authorization": "Bearer " + clientKeyA,
	}, map[string]any{
		"model":    "keyring/gpt-4.1",
		"messages": []map[string]any{{"role": "user", "content": "redirect test"}},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("redirect test status=%d body=%s", resp.StatusCode, raw)
	}
	gotAuth, _ := redirectedAuth.Load().(string)
	if gotAuth != "" {
		t.Fatalf("CRITICAL: cross-origin redirect leaked Authorization header %q", gotAuth)
	}
}

func TestManagementResourceServedStaticallyWithStrictCSP(t *testing.T) {
	t.Setenv("KEYRING_INT_PRIMARY", upstreamPrimary)
	up := newMockUpstream(t, nil)
	cpa := startCPA(t, cpaOptions{
		apiKeys:           []string{clientKeyA},
		includeKeyringBin: true,
		keyringYAML:       standardKeyringYAML(up.server.URL+"/v1", true),
	})

	r1, b1 := doJSONRequest(t, cpa.client, http.MethodGet, cpa.baseURL+"/v0/resource/plugins/keyring/open", nil, nil)
	r2, b2 := doJSONRequest(t, cpa.client, http.MethodGet, cpa.baseURL+"/v0/resource/plugins/keyring/open", map[string]string{
		"Authorization": "Bearer test-mgmt-secret",
	}, nil)
	if r1.StatusCode != http.StatusOK || r2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on static resource, got %d / %d", r1.StatusCode, r2.StatusCode)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatal("static resource body varied across requests")
	}
	if got := r1.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	csp := r1.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "connect-src 'self'") || !strings.Contains(csp, "frame-ancestors 'self'") {
		t.Fatalf("unexpected CSP header: %q", csp)
	}
}
