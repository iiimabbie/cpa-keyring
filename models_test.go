package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestResponseInterceptOpenAIAndClaudeInjection(t *testing.T) {
	cfg := testCompiledConfig(t, map[string]string{"KEY_PRIMARY": "sk-primary-secret-99999"})

	t.Run("OpenAI list injects only authorized aliases", func(t *testing.T) {
		raw, _ := json.Marshal(map[string]any{
			"Kind":         "model_list",
			"SourceFormat": "openai",
			"Metadata":     map[string]any{"caller_scope": scopeOf("client-a")},
			"Body":         []byte(`{"object":"list","data":[{"id":"native-model","object":"model"}]}`),
		})
		res, err := handleResponseInterceptAfter(cfg, raw)
		if err != nil {
			t.Fatal(err)
		}
		body := res.(map[string]any)["Body"].([]byte)
		var parsed struct {
			Object string `json:"object"`
			Data   []struct {
				ID      string `json:"id"`
				OwnedBy string `json:"owned_by"`
			} `json:"data"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			t.Fatal(err)
		}
		if len(parsed.Data) != 2 || parsed.Data[1].ID != "keyring/gpt-4.1" || parsed.Data[1].OwnedBy != "team-a" {
			t.Fatalf("unexpected injected OpenAI list: %s", body)
		}
		if strings.Contains(string(body), "keyring/secret-model") {
			t.Fatalf("unauthorized alias leaked into OpenAI list: %s", body)
		}
	})

	t.Run("Claude list injects authorized aliases and updates cursors", func(t *testing.T) {
		raw, _ := json.Marshal(map[string]any{
			"Kind":         "model_list",
			"SourceFormat": "claude",
			"Metadata":     map[string]any{"caller_scope": scopeOf("client-a")},
			"Body":         []byte(`{"data":[{"id":"claude-sonnet-4","type":"model"}],"has_more":false,"first_id":"claude-sonnet-4","last_id":"claude-sonnet-4"}`),
		})
		res, err := handleResponseInterceptAfter(cfg, raw)
		if err != nil {
			t.Fatal(err)
		}
		body := res.(map[string]any)["Body"].([]byte)
		var parsed struct {
			Data []struct {
				ID          string `json:"id"`
				Type        string `json:"type"`
				DisplayName string `json:"display_name"`
			} `json:"data"`
			FirstID string `json:"first_id"`
			LastID  string `json:"last_id"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			t.Fatal(err)
		}
		if len(parsed.Data) != 2 || parsed.Data[1].ID != "keyring/gpt-4.1" || parsed.Data[1].Type != "model" {
			t.Fatalf("unexpected injected Claude list: %s", body)
		}
		if parsed.FirstID != "claude-sonnet-4" || parsed.LastID != "keyring/gpt-4.1" {
			t.Fatalf("Claude cursors not updated: first=%q last=%q", parsed.FirstID, parsed.LastID)
		}
	})

	t.Run("Claude empty list sets both first_id and last_id", func(t *testing.T) {
		raw, _ := json.Marshal(map[string]any{
			"Kind":         "model_list",
			"SourceFormat": "claude",
			"Metadata":     map[string]any{"caller_scope": scopeOf("client-a")},
			"Body":         []byte(`{"data":[],"has_more":false,"first_id":"","last_id":""}`),
		})
		res, err := handleResponseInterceptAfter(cfg, raw)
		if err != nil {
			t.Fatal(err)
		}
		body := res.(map[string]any)["Body"].([]byte)
		var parsed struct {
			FirstID string `json:"first_id"`
			LastID  string `json:"last_id"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			t.Fatal(err)
		}
		if parsed.FirstID != "keyring/gpt-4.1" || parsed.LastID != "keyring/gpt-4.1" {
			t.Fatalf("empty Claude list cursors wrong: first=%q last=%q", parsed.FirstID, parsed.LastID)
		}
	})

	t.Run("missing caller_scope never falls back to RequestHeaders", func(t *testing.T) {
		raw, _ := json.Marshal(map[string]any{
			"Kind":           "model_list",
			"SourceFormat":   "openai",
			"RequestHeaders": http.Header{"Authorization": []string{"Bearer client-a"}},
			"Body":           []byte(`{"object":"list","data":[]}`),
		})
		res, err := handleResponseInterceptAfter(cfg, raw)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.(map[string]any)) != 0 {
			t.Fatalf("expected unchanged response without host caller_scope, got %#v", res)
		}
	})

	t.Run("disabled bound accounts hide aliases", func(t *testing.T) {
		raw, _ := json.Marshal(map[string]any{
			"Kind":     "model_list",
			"Metadata": map[string]any{"caller_scope": scopeOf("client-disabled")},
			"Body":     []byte(`{"object":"list","data":[]}`),
		})
		res, err := handleResponseInterceptAfter(cfg, raw)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.(map[string]any)) != 0 {
			t.Fatalf("expected no alias injection when all bound accounts are disabled, got %#v", res)
		}
	})

	t.Run("non-model_list and unsupported formats stay untouched", func(t *testing.T) {
		for _, raw := range []string{
			`{"Kind":"execution","Metadata":{"caller_scope":"` + scopeOf("client-a") + `"},"Body":"eyJvYmplY3QiOiJsaXN0IiwiZGF0YSI6W119"}`,
			`{"Kind":"model_list","Metadata":{"caller_scope":"` + scopeOf("client-a") + `"},"Body":"eyJtb2RlbHMiOlt7InNsdWciOiJjb2RleC0xIn1dfQ=="}`,
			`{"Kind":"model_list","Metadata":{"caller_scope":"` + scopeOf("client-a") + `"},"Body":"eyJtb2RlbHMiOlt7Im5hbWUiOiJtb2RlbHMvZ2VtaW5pIn1dfQ=="}`,
		} {
			res, err := handleResponseInterceptAfter(cfg, []byte(raw))
			if err != nil {
				t.Fatal(err)
			}
			if len(res.(map[string]any)) != 0 {
				t.Fatalf("expected untouched response for %s, got %#v", raw, res)
			}
		}
	})
}

func TestManagementResourceIsStaticWithStrictCSP(t *testing.T) {
	regRes, err := dispatch("management.register", nil)
	if err != nil {
		t.Fatal(err)
	}
	regMap := regRes.(map[string]any)
	if _, hasRoutes := regMap["routes"]; hasRoutes {
		t.Fatalf("unexpected dynamic management routes: %#v", regMap)
	}
	resources := regMap["resources"].([]any)
	if len(resources) != 1 || resources[0].(map[string]any)["Path"] != "/open" {
		t.Fatalf("unexpected management resources: %#v", resources)
	}

	h1, err := dispatch("management.handle", []byte(`{"Method":"GET","Path":"/v0/resource/plugins/keyring/open"}`))
	if err != nil {
		t.Fatal(err)
	}
	h2, err := dispatch("management.handle", []byte(`{"Method":"GET","Path":"/v0/resource/plugins/keyring/open","Headers":{"Authorization":["Bearer anything"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	m1 := h1.(map[string]any)
	m2 := h2.(map[string]any)
	if string(m1["Body"].([]byte)) != string(m2["Body"].([]byte)) {
		t.Fatal("management resource response must be static and independent of request headers")
	}
	headers := m1["Headers"].(http.Header)
	csp := headers.Get("Content-Security-Policy")
	if !strings.Contains(csp, "connect-src 'self'") || !strings.Contains(csp, "frame-ancestors 'self'") {
		t.Fatalf("missing strict CSP directives: %q", csp)
	}
}
