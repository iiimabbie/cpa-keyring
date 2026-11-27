package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestManagementPageSecurityContract(t *testing.T) {
	if strings.Contains(page, "__KEYRING_VERSION__") {
		t.Fatal("page version placeholder was not substituted")
	}
	if !strings.Contains(page, "v"+version) {
		t.Fatalf("page does not contain version v%s", version)
	}

	forbiddenPatterns := []struct {
		pattern string
		reason  string
	}{
		{"innerHTML", "dynamic innerHTML risks stored XSS with managementKey"},
		{"outerHTML", "outerHTML risks stored XSS"},
		{"insertAdjacentHTML", "insertAdjacentHTML risks stored XSS"},
		{"document.write", "document.write risks XSS"},
		{"eval(", "eval is forbidden"},
		{"new Function", "dynamic Function constructor is forbidden"},
		{"sessionStorage", "must never persist config/secrets in sessionStorage"},
		{"localStorage.setItem", "must never write drafts/secrets to localStorage"},
		{"api.github.com", "management resource must not make third-party JS fetches (strict connect-src 'self')"},
		{"/v8/management", "store policy restricts managementKey reuse strictly to /v0/management"},
		{"auth-files", "V1 executor-owned pool must not depend on CPA native auth-files"},
		{"/v1/models", "must never call /v1/models from management page"},
		{"serviceWorker", "must never mutate origin-wide service workers"},
	}

	// Only inspect script/HTML logic outside localized copy where "/v1/models" is mentioned in help prose.
	_, scriptSection, hasScript := strings.Cut(page, "<script>")
	if !hasScript {
		t.Fatal("missing <script> block in page.html")
	}
	// Strip translations object? Better: verify none of the dangerous APIs appear anywhere in script,
	// and allow "/v1/models" only inside translation strings (not in fetch() calls).
	for _, fp := range forbiddenPatterns {
		if fp.pattern == "/v1/models" {
			if strings.Contains(scriptSection, `fetch("/v1/`) || strings.Contains(scriptSection, `fetch('/v1/`) || strings.Contains(scriptSection, `api("../v1`) {
				t.Fatalf("forbidden fetch to /v1/ detected in page.html script: %s", fp.reason)
			}
			continue
		}
		if strings.Contains(scriptSection, fp.pattern) {
			t.Fatalf("forbidden pattern %q found in page.html script (%s)", fp.pattern, fp.reason)
		}
	}

	if !strings.Contains(scriptSection, `fetch("/v0/management/" + path`) {
		t.Fatal("page.html must scope all management fetches to same-origin /v0/management/")
	}
	if !strings.Contains(scriptSection, "if (chars.length < 16) return \"••••\"") {
		t.Fatal("page.html maskKey must mask keys shorter than 16 Unicode characters")
	}
}

func TestManagementHandleHeadersAndStaticInvariance(t *testing.T) {
	respA, err := dispatch("management.handle", []byte(`{"Method":"GET","Path":"/v0/resource/plugins/keyring/open"}`))
	if err != nil {
		t.Fatal(err)
	}
	respB, err := dispatch("management.handle", []byte(`{"Method":"GET","Path":"/v0/resource/plugins/keyring/open","Headers":{"Authorization":["Bearer secret"],"Cookie":["a=b"]},"Query":{"x":["1"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	a := respA.(map[string]any)
	b := respB.(map[string]any)
	if a["StatusCode"] != http.StatusOK || b["StatusCode"] != http.StatusOK {
		t.Fatalf("unexpected status codes: %v / %v", a["StatusCode"], b["StatusCode"])
	}
	if string(a["Body"].([]byte)) != string(b["Body"].([]byte)) {
		t.Fatal("resource handler output changed across inputs; must be static")
	}
	h := a["Headers"].(http.Header)
	for _, want := range []struct {
		header string
		substr string
	}{
		{"Content-Type", "text/html"},
		{"Cache-Control", "no-store"},
		{"X-Content-Type-Options", "nosniff"},
		{"Referrer-Policy", "no-referrer"},
		{"Content-Security-Policy", "default-src 'none'"},
		{"Content-Security-Policy", "connect-src 'self'"},
		{"Content-Security-Policy", "frame-ancestors 'self'"},
		{"Content-Security-Policy", "base-uri 'none'"},
		{"Content-Security-Policy", "form-action 'none'"},
	} {
		if got := h.Get(want.header); !strings.Contains(got, want.substr) {
			t.Fatalf("header %s = %q, want substring %q", want.header, got, want.substr)
		}
	}
}

func TestHostileMetadataValuesJSONEscapedSafely(t *testing.T) {
	hostile := `<img src=x onerror=alert(1)>`
	cfg, err := compileConfig(pluginConfig{
		Enabled: true,
		Upstream: upstreamConfig{
			BaseURL: "https://upstream.example.test/v1",
			Accounts: []accountConfig{
				{ID: "acct-1", Name: hostile, APIKey: "sk-secret-1234567890abcdef"},
			},
		},
		Aliases: []aliasConfig{
			{ID: "keyring/gpt-4.1", UpstreamModel: "gpt-4.1", OwnedBy: hostile},
		},
		Keys: []keyRule{
			{Scope: scopeOf("k1"), Name: hostile, Note: hostile, Accounts: []string{"acct-1"}, Aliases: []string{"keyring/gpt-4.1"}},
		},
	}, nil)
	if err != nil {
		t.Fatalf("compileConfig failed on valid hostile display metadata: %v", err)
	}
	raw, _ := json.Marshal(map[string]any{
		"Kind":         "model_list",
		"SourceFormat": "openai",
		"Metadata":     map[string]any{"caller_scope": scopeOf("k1")},
		"Body":         []byte(`{"object":"list","data":[]}`),
	})
	res, err := handleResponseInterceptAfter(cfg, raw)
	if err != nil {
		t.Fatal(err)
	}
	body := res.(map[string]any)["Body"].([]byte)
	if strings.Contains(string(body), "<img") {
		t.Fatalf("expected JSON HTML-escaped angle brackets in model list JSON, got %s", body)
	}
}
