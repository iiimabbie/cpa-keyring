package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func mustConfigure(t *testing.T, schemaVersion uint32, yamlText string) map[string]any {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"schema_version": schemaVersion,
		"config_yaml":    []byte(yamlText),
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := dispatch("plugin.register", payload)
	if err != nil {
		t.Fatalf("plugin.register failed: %v", err)
	}
	return res.(map[string]any)
}

func TestConfigureEmptyInstallLoadsCleanly(t *testing.T) {
	res := mustConfigure(t, 10, "enabled: true\npriority: 0\n")
	if got := res["schema_version"].(uint32); got != 6 {
		t.Fatalf("negotiated schema_version = %d, want 6", got)
	}
	caps := res["capabilities"].(map[string]any)
	if caps["model_router"] != true || caps["executor"] != true || caps["response_interceptor"] != true || caps["management_api"] != true {
		t.Fatalf("unexpected capabilities: %#v", caps)
	}
	if _, hasScheduler := caps["scheduler"]; hasScheduler {
		t.Fatalf("scheduler capability must be removed: %#v", caps)
	}
	if _, hasReqInt := caps["request_interceptor"]; hasReqInt {
		t.Fatalf("request_interceptor capability must be removed: %#v", caps)
	}
	if caps["executor_model_scope"] != "static" {
		t.Fatalf("executor_model_scope = %v, want static", caps["executor_model_scope"])
	}
	cfg := loadedConfig()
	if cfg.aliasPrefix != defaultAliasPrefix {
		t.Fatalf("default aliasPrefix = %q, want %q", cfg.aliasPrefix, defaultAliasPrefix)
	}
}

func TestConfigureRejectsOldSchemaVersion(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{
		"schema_version": 5,
		"config_yaml":    []byte("enabled: true\n"),
	})
	if _, err := dispatch("plugin.register", payload); err == nil {
		t.Fatal("expected error for schema_version < 6")
	}
}

func TestCompileConfigValidationErrors(t *testing.T) {
	validScope := scopeOf("client-key-a")
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "empty alias_prefix",
			yaml: "enabled: true\nalias_prefix: \"\"\n",
			want: "alias_prefix must not be empty",
		},
		{
			name: "reserved acp prefix exact",
			yaml: "enabled: true\nalias_prefix: \"acp/\"\n",
			want: "reserved Home prefix",
		},
		{
			name: "reserved acp prefix overlap",
			yaml: "enabled: true\nalias_prefix: \"acp\"\n",
			want: "reserved Home prefix",
		},
		{
			name: "alias_prefix with parens",
			yaml: "enabled: true\nalias_prefix: \"kr(1)/\"\n",
			want: "invalid alias_prefix",
		},
		{
			name: "missing base_url when account configured",
			yaml: "enabled: true\nupstream:\n  accounts:\n    - id: a1\n      api_key_env: KEY_A\n",
			want: "upstream.base_url is required",
		},
		{
			name: "base_url with userinfo",
			yaml: "enabled: true\nupstream:\n  base_url: https://user:pass@api.example.com/v1\n",
			want: "userinfo",
		},
		{
			name: "base_url with query",
			yaml: "enabled: true\nupstream:\n  base_url: https://api.example.com/v1?foo=1\n",
			want: "query parameters",
		},
		{
			name: "base_url with non-http scheme",
			yaml: "enabled: true\nupstream:\n  base_url: file:///etc/passwd\n",
			want: "http or https",
		},
		{
			name: "account both api_key and api_key_env",
			yaml: "enabled: true\nupstream:\n  base_url: https://api.example.com/v1\n  accounts:\n    - id: a1\n      api_key: sk-123\n      api_key_env: KEY_A\n",
			want: "not both",
		},
		{
			name: "account neither api_key nor api_key_env",
			yaml: "enabled: true\nupstream:\n  base_url: https://api.example.com/v1\n  accounts:\n    - id: a1\n",
			want: "must set api_key_env or api_key",
		},
		{
			name: "account restricted header",
			yaml: "enabled: true\nupstream:\n  base_url: https://api.example.com/v1\n  accounts:\n    - id: a1\n      api_key_env: KEY_A\n      headers:\n        Authorization: Bearer bad\n",
			want: "is not allowed",
		},
		{
			name: "alias without required prefix",
			yaml: "enabled: true\nupstream:\n  base_url: https://api.example.com/v1\naliases:\n  - id: gpt-4o\n    upstream_model: gpt-4o\n",
			want: "must start with alias_prefix",
		},
		{
			name: "alias with parens",
			yaml: "enabled: true\nupstream:\n  base_url: https://api.example.com/v1\naliases:\n  - id: keyring/gpt(high)\n    upstream_model: gpt-4o\n",
			want: "invalid alias id",
		},
		{
			name: "key rule unknown account",
			yaml: "enabled: true\nupstream:\n  base_url: https://api.example.com/v1\nkeys:\n  - scope: " + validScope + "\n    accounts: [missing]\n",
			want: "unknown account",
		},
		{
			name: "key rule unknown exact alias",
			yaml: "enabled: true\nupstream:\n  base_url: https://api.example.com/v1\nkeys:\n  - scope: " + validScope + "\n    aliases: [keyring/missing]\n",
			want: "unknown alias",
		},
		{
			name: "invalid scope",
			yaml: "enabled: true\nkeys:\n  - scope: not-a-sha256\n",
			want: "invalid caller scope",
		},
		{
			name: "unknown top-level field rejected",
			yaml: "enabled: true\nunknown_field: 1\n",
			want: "keyring configuration",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payload, _ := json.Marshal(map[string]any{
				"schema_version": 6,
				"config_yaml":    []byte(tc.yaml),
			})
			_, err := configure(payload)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
}

func TestMaskSecretShortAndUnicodeKeys(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "••••"},
		{"abc", "••••"},
		{"123456", "••••"},
		{"123456789", "••••"},
		{"123456789012345", "••••"},
		{"sk-1234567890abcd", "sk-1…abcd"},
		{"金鑰一二三四五六七八九十甲乙丙丁", "金鑰一二…甲乙丙丁"},
	}
	for _, tc := range cases {
		if got := maskSecret(tc.in); got != tc.want {
			t.Errorf("maskSecret(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNormalizeModelNameAndPrefix(t *testing.T) {
	cfg := &compiledConfig{aliasPrefix: "keyring/"}
	if !cfg.matchesProtectedPrefix("  KEYRING/GPT-4.1(high) ") {
		t.Fatal("expected trimmed case-folded prefix match with suffix")
	}
	if cfg.matchesProtectedPrefix("gpt-4.1") {
		t.Fatal("unexpected prefix match for bare model")
	}
	canonical, hasSuffix := normalizeModelName(" Keyring/GPT-4.1(High) ")
	if canonical != "keyring/gpt-4.1(high)" || !hasSuffix {
		t.Fatalf("normalizeModelName got (%q, %v)", canonical, hasSuffix)
	}
}
