package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type recordedUpstreamCall struct {
	URL     string
	Headers http.Header
	Body    []byte
	Stream  bool
	OpID    string
}

type mockHostBridge struct {
	mu              sync.Mutex
	opSeq           atomic.Int64
	streamSeq       atomic.Int64
	calls           []recordedUpstreamCall
	canceledOps     []string
	doHandler       func(req rpcHostHTTPRequest) (rpcHostHTTPResponse, error)
	doStreamHandler func(req rpcHostHTTPRequest) (int, http.Header, [][]byte, string, error)
	upstreamStreams map[string]*mockUpstreamStream
	emittedChunks   map[string][][]byte
	closedStreams   map[string]*rpcStreamCloseRequest
	streamDoneCh    map[string]chan struct{}
}

type mockUpstreamStream struct {
	chunks [][]byte
	idx    int
	errMsg string
	closed bool
}

func newMockHostBridge() *mockHostBridge {
	return &mockHostBridge{
		upstreamStreams: make(map[string]*mockUpstreamStream),
		emittedChunks:   make(map[string][][]byte),
		closedStreams:   make(map[string]*rpcStreamCloseRequest),
		streamDoneCh:    make(map[string]chan struct{}),
	}
}

func (m *mockHostBridge) streamDone(pluginStreamID string) <-chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	ch, ok := m.streamDoneCh[pluginStreamID]
	if !ok {
		ch = make(chan struct{})
		m.streamDoneCh[pluginStreamID] = ch
	}
	return ch
}

func (m *mockHostBridge) call(method string, payload any) (json.RawMessage, error) {
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	switch method {
	case "host.http.operation_open":
		id := fmt.Sprintf("op-%d", m.opSeq.Add(1))
		b, _ := json.Marshal(rpcHostHTTPOperationOpenResponse{OperationID: id})
		return b, nil
	case "host.http.cancel":
		var req struct {
			OperationID string `json:"operation_id"`
		}
		_ = json.Unmarshal(rawPayload, &req)
		m.mu.Lock()
		m.canceledOps = append(m.canceledOps, req.OperationID)
		m.mu.Unlock()
		return json.RawMessage(`{}`), nil
	case "host.http.do":
		var req rpcHostHTTPRequest
		if err := json.Unmarshal(rawPayload, &req); err != nil {
			return nil, err
		}
		m.mu.Lock()
		m.calls = append(m.calls, recordedUpstreamCall{
			URL:     req.URL,
			Headers: req.Headers.Clone(),
			Body:    bytes.Clone(req.Body),
			Stream:  false,
			OpID:    req.OperationID,
		})
		m.mu.Unlock()
		if m.doHandler == nil {
			return nil, errors.New("unexpected host.http.do")
		}
		resp, err := m.doHandler(req)
		if err != nil {
			return nil, err
		}
		b, _ := json.Marshal(resp)
		return b, nil
	case "host.http.do_stream":
		var req rpcHostHTTPRequest
		if err := json.Unmarshal(rawPayload, &req); err != nil {
			return nil, err
		}
		m.mu.Lock()
		m.calls = append(m.calls, recordedUpstreamCall{
			URL:     req.URL,
			Headers: req.Headers.Clone(),
			Body:    bytes.Clone(req.Body),
			Stream:  true,
			OpID:    req.OperationID,
		})
		m.mu.Unlock()
		if m.doStreamHandler == nil {
			return nil, errors.New("unexpected host.http.do_stream")
		}
		status, headers, chunks, errMsg, err := m.doStreamHandler(req)
		if err != nil {
			return nil, err
		}
		sid := fmt.Sprintf("up-%d", m.streamSeq.Add(1))
		m.mu.Lock()
		m.upstreamStreams[sid] = &mockUpstreamStream{chunks: chunks, errMsg: errMsg}
		m.mu.Unlock()
		b, _ := json.Marshal(rpcHostHTTPStreamResponse{
			StatusCode: status,
			Headers:    headers,
			StreamID:   sid,
		})
		return b, nil
	case "host.http.stream_read":
		var req struct {
			StreamID string `json:"stream_id"`
		}
		_ = json.Unmarshal(rawPayload, &req)
		m.mu.Lock()
		st := m.upstreamStreams[req.StreamID]
		if st == nil {
			m.mu.Unlock()
			return nil, fmt.Errorf("unknown stream %s", req.StreamID)
		}
		var out rpcHostHTTPStreamReadResponse
		if st.idx < len(st.chunks) {
			out.Payload = st.chunks[st.idx]
			st.idx++
		} else if st.errMsg != "" {
			out.Error = st.errMsg
			st.errMsg = ""
		} else {
			out.Done = true
		}
		m.mu.Unlock()
		b, _ := json.Marshal(out)
		return b, nil
	case "host.http.stream_close":
		var req struct {
			StreamID string `json:"stream_id"`
		}
		_ = json.Unmarshal(rawPayload, &req)
		m.mu.Lock()
		if st := m.upstreamStreams[req.StreamID]; st != nil {
			st.closed = true
		}
		m.mu.Unlock()
		return json.RawMessage(`{}`), nil
	case "host.stream.emit":
		var req rpcStreamEmitRequest
		_ = json.Unmarshal(rawPayload, &req)
		m.mu.Lock()
		m.emittedChunks[req.StreamID] = append(m.emittedChunks[req.StreamID], bytes.Clone(req.Payload))
		m.mu.Unlock()
		return json.RawMessage(`{}`), nil
	case "host.stream.close":
		var req rpcStreamCloseRequest
		_ = json.Unmarshal(rawPayload, &req)
		m.mu.Lock()
		m.closedStreams[req.StreamID] = &req
		ch, ok := m.streamDoneCh[req.StreamID]
		if !ok {
			ch = make(chan struct{})
			m.streamDoneCh[req.StreamID] = ch
		}
		select {
		case <-ch:
		default:
			close(ch)
		}
		m.mu.Unlock()
		return json.RawMessage(`{}`), nil
	default:
		return nil, fmt.Errorf("unsupported mock host method %s", method)
	}
}

func testCompiledConfig(t *testing.T, env map[string]string) *compiledConfig {
	t.Helper()
	scopeA := scopeOf("client-a")
	scopeNoAccts := scopeOf("client-no-accts")
	scopeDisabled := scopeOf("client-disabled")
	cfg, err := compileConfig(pluginConfig{
		Enabled: true,
		Upstream: upstreamConfig{
			BaseURL:        "https://upstream.example.test/v1/",
			TimeoutSeconds: 5,
			Accounts: []accountConfig{
				{ID: "acct-primary", Name: "Primary", APIKeyEnv: "KEY_PRIMARY", Priority: 20, Headers: map[string]string{"X-Tenant": "a"}},
				{ID: "acct-backup", Name: "Backup", APIKey: "sk-backup-secret-value-12345", Priority: 10},
				{ID: "acct-other", Name: "Other", APIKey: "sk-other-secret-value-67890", Priority: 100},
				{ID: "acct-disabled", Name: "Disabled", APIKey: "sk-disabled-secret-00000", Priority: 50, Enabled: new(false)},
			},
		},
		Aliases: []aliasConfig{
			{ID: "keyring/gpt-4.1", UpstreamModel: "gpt-4.1-2025-04-14", OwnedBy: "team-a"},
			{ID: "keyring/secret-model", UpstreamModel: "o3-pro"},
		},
		Keys: []keyRule{
			{Scope: scopeA, Name: "Client A", Accounts: []string{"acct-primary", "acct-backup"}, Aliases: []string{"keyring/gpt-4.1"}},
			{Scope: scopeNoAccts, Name: "No Accounts", Aliases: []string{"keyring/gpt-4.1"}},
			{Scope: scopeDisabled, Name: "Disabled Only", Accounts: []string{"acct-disabled"}, Aliases: []string{"keyring/gpt-4.1"}},
		},
	}, func(name string) (string, bool) {
		v, ok := env[name]
		return v, ok
	})
	if err != nil {
		t.Fatalf("compileConfig: %v", err)
	}
	return cfg
}

func TestModelRouteClaimsProtectedNamespaceFailClosed(t *testing.T) {
	cfg := testCompiledConfig(t, map[string]string{"KEY_PRIMARY": "sk-primary-1234567890"})

	for _, model := range []string{"keyring/gpt-4.1", " KEYRING/GPT-4.1(high) ", "keyring/unconfigured"} {
		raw, _ := json.Marshal(map[string]any{"RequestedModel": model})
		res, err := handleModelRoute(cfg, raw)
		if err != nil {
			t.Fatalf("route %q: %v", model, err)
		}
		m := res.(map[string]any)
		if m["Handled"] != true || m["TargetKind"] != "self" {
			t.Fatalf("route %q = %#v, want Handled=true TargetKind=self", model, m)
		}
	}

	raw, _ := json.Marshal(map[string]any{"RequestedModel": "gpt-4.1"})
	res, err := handleModelRoute(cfg, raw)
	if err != nil {
		t.Fatal(err)
	}
	if res.(map[string]any)["Handled"] != false {
		t.Fatalf("unrelated model must not be handled: %#v", res)
	}
}

func TestExecutorAuthZFailClosedZeroUpstreamCalls(t *testing.T) {
	cfg := testCompiledConfig(t, map[string]string{"KEY_PRIMARY": "sk-primary-1234567890"})
	bridge := newMockHostBridge()

	cases := []struct {
		name       string
		req        executorRequest
		wantStatus int
		wantCode   string
	}{
		{
			name: "missing caller_scope even with Authorization header",
			req: executorRequest{
				Model:   "keyring/gpt-4.1",
				Headers: http.Header{"Authorization": []string{"Bearer client-a"}},
				Payload: []byte(`{"model":"keyring/gpt-4.1","messages":[]}`),
			},
			wantStatus: http.StatusUnauthorized,
			wantCode:   "request_scoped",
		},
		{
			name: "unbound caller_scope",
			req: executorRequest{
				Model:    "keyring/gpt-4.1",
				Metadata: map[string]any{"caller_scope": scopeOf("unknown-client")},
				Payload:  []byte(`{"model":"keyring/gpt-4.1","messages":[]}`),
			},
			wantStatus: http.StatusForbidden,
			wantCode:   "request_scoped",
		},
		{
			name: "disallowed alias",
			req: executorRequest{
				Model:    "keyring/secret-model",
				Metadata: map[string]any{"caller_scope": scopeOf("client-a")},
				Payload:  []byte(`{"model":"keyring/secret-model","messages":[]}`),
			},
			wantStatus: http.StatusForbidden,
			wantCode:   "request_scoped",
		},
		{
			name: "thinking suffix rejected",
			req: executorRequest{
				Model:    "keyring/gpt-4.1(high)",
				Metadata: map[string]any{"caller_scope": scopeOf("client-a")},
				Payload:  []byte(`{"model":"keyring/gpt-4.1(high)","messages":[]}`),
			},
			wantStatus: http.StatusBadRequest,
			wantCode:   "request_scoped",
		},
		{
			name: "no bound accounts",
			req: executorRequest{
				Model:    "keyring/gpt-4.1",
				Metadata: map[string]any{"caller_scope": scopeOf("client-no-accts")},
				Payload:  []byte(`{"model":"keyring/gpt-4.1","messages":[]}`),
			},
			wantStatus: http.StatusForbidden,
			wantCode:   "request_scoped",
		},
		{
			name: "all bound accounts disabled",
			req: executorRequest{
				Model:    "keyring/gpt-4.1",
				Metadata: map[string]any{"caller_scope": scopeOf("client-disabled")},
				Payload:  []byte(`{"model":"keyring/gpt-4.1","messages":[]}`),
			},
			wantStatus: http.StatusServiceUnavailable,
			wantCode:   "auth_unavailable",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(tc.req)
			_, err := handleExecutorExecute(cfg, bridge, raw)
			pe, ok := errors.AsType[*pluginError](err)
			if !ok || pe == nil {
				t.Fatalf("expected *pluginError, got %T (%v)", err, err)
			}
			if pe.HTTPStatus != tc.wantStatus || pe.Code != tc.wantCode {
				t.Fatalf("got status=%d code=%q, want status=%d code=%q", pe.HTTPStatus, pe.Code, tc.wantStatus, tc.wantCode)
			}
		})
	}
	if len(bridge.calls) != 0 {
		t.Fatalf("expected 0 upstream calls on denied requests, got %d", len(bridge.calls))
	}
}

func TestExecutorExecuteRetryWithinAuthorizedAccountsOnly(t *testing.T) {
	cfg := testCompiledConfig(t, map[string]string{"KEY_PRIMARY": "sk-primary-secret-99999"})
	bridge := newMockHostBridge()

	bridge.doHandler = func(req rpcHostHTTPRequest) (rpcHostHTTPResponse, error) {
		auth := req.Headers.Get("Authorization")
		if auth == "Bearer sk-primary-secret-99999" {
			return rpcHostHTTPResponse{
				StatusCode: http.StatusTooManyRequests,
				Headers:    http.Header{"Retry-After": []string{"7"}},
				Body:       []byte(`{"error":{"message":"rate limited key sk-primary-secret-99999"}}`),
			}, nil
		}
		if auth == "Bearer sk-backup-secret-value-12345" {
			return rpcHostHTTPResponse{
				StatusCode: http.StatusOK,
				Headers:    http.Header{"Content-Type": []string{"application/json"}},
				Body:       []byte(`{"id":"chatcmpl-1","object":"chat.completion","choices":[]}`),
			}, nil
		}
		t.Fatalf("unauthorized upstream credential used: %q", auth)
		return rpcHostHTTPResponse{}, nil
	}

	raw, _ := json.Marshal(executorRequest{
		Model: "keyring/gpt-4.1",
		Headers: http.Header{
			"Authorization":  []string{"Bearer client-a"},
			"X-Api-Key":      []string{"client-a"},
			"X-Goog-Api-Key": []string{"client-a"},
			"Cookie":         []string{"session=secret"},
		},
		Metadata: map[string]any{"caller_scope": scopeOf("client-a")},
		Payload:  []byte(`{"model":"keyring/gpt-4.1","messages":[{"role":"user","content":"hi"}],"stream":true}`),
	})

	res, err := handleExecutorExecute(cfg, bridge, raw)
	if err != nil {
		t.Fatalf("execute failed: %v", err)
	}
	m := res.(map[string]any)
	attr := m["attribution"].(*usageAttribution)
	if attr.AuthIndex != "acct-backup" || attr.AuthType != "api_key" || attr.Source != "Backup" {
		t.Fatalf("unexpected attribution: %#v", attr)
	}
	if len(bridge.calls) != 2 {
		t.Fatalf("expected 2 upstream attempts (primary then backup), got %d", len(bridge.calls))
	}
	if bridge.calls[0].OpID == bridge.calls[1].OpID {
		t.Fatalf("retry reused operation_id %q", bridge.calls[0].OpID)
	}
	if bridge.calls[0].URL != "https://upstream.example.test/v1/chat/completions" {
		t.Fatalf("unexpected upstream URL: %q", bridge.calls[0].URL)
	}
	// Verify body rewrite and stripped caller headers.
	for i, c := range bridge.calls {
		var body map[string]any
		if err := json.Unmarshal(c.Body, &body); err != nil {
			t.Fatal(err)
		}
		if body["model"] != "gpt-4.1-2025-04-14" || body["stream"] != false {
			t.Fatalf("call %d body not rewritten properly: %s", i, c.Body)
		}
		for _, forbidden := range []string{"X-Api-Key", "X-Goog-Api-Key", "Cookie"} {
			if got := c.Headers.Get(forbidden); got != "" {
				t.Fatalf("call %d leaked caller header %s=%q", i, forbidden, got)
			}
		}
		if strings.Contains(c.Headers.Get("Authorization"), "client-a") {
			t.Fatalf("call %d leaked client key in Authorization", i)
		}
	}
}

func TestExecutorExecuteDoesNotRetry400AndRedactsSecrets(t *testing.T) {
	cfg := testCompiledConfig(t, map[string]string{"KEY_PRIMARY": "sk-primary-secret-99999"})
	bridge := newMockHostBridge()
	bridge.doHandler = func(req rpcHostHTTPRequest) (rpcHostHTTPResponse, error) {
		return rpcHostHTTPResponse{
			StatusCode: http.StatusBadRequest,
			Body:       []byte(`{"error":{"message":"bad request with sk-primary-secret-99999"}}`),
		}, nil
	}
	raw, _ := json.Marshal(executorRequest{
		Model:    "keyring/gpt-4.1",
		Metadata: map[string]any{"caller_scope": scopeOf("client-a")},
		Payload:  []byte(`{"model":"keyring/gpt-4.1","messages":[]}`),
	})
	_, err := handleExecutorExecute(cfg, bridge, raw)
	pe, ok := errors.AsType[*pluginError](err)
	if !ok || pe.HTTPStatus != http.StatusBadRequest || pe.Code != "request_scoped" {
		t.Fatalf("unexpected error: %#v", err)
	}
	if len(bridge.calls) != 1 {
		t.Fatalf("400 must not retry; got %d calls", len(bridge.calls))
	}
	if strings.Contains(pe.Message, "sk-primary-secret-99999") {
		t.Fatalf("error message leaked upstream API key: %q", pe.Message)
	}
}

func TestExecutorStreamPreFirstChunkRetryAndLargeStreamNoDeadlock(t *testing.T) {
	cfg := testCompiledConfig(t, map[string]string{"KEY_PRIMARY": "sk-primary-secret-99999"})
	bridge := newMockHostBridge()

	// Build 25 SSE events split across awkward chunk boundaries (> 16 stream bridge buffer).
	var streamChunks [][]byte
	for i := range 25 {
		ev := fmt.Sprintf(": keepalive\r\ndata: {\"id\":\"c-%d\",\"choices\":[{\"delta\":{\"content\":\"x\"}}]}\r\n\r\n", i)
		mid := len(ev) / 2
		streamChunks = append(streamChunks, []byte(ev[:mid]), []byte(ev[mid:]))
	}
	streamChunks = append(streamChunks, []byte("data: [DONE]\n\n"))

	bridge.doStreamHandler = func(req rpcHostHTTPRequest) (int, http.Header, [][]byte, string, error) {
		if req.Headers.Get("Authorization") == "Bearer sk-primary-secret-99999" {
			return http.StatusServiceUnavailable, http.Header{}, [][]byte{[]byte(`{"error":{"message":"overloaded"}}`)}, "", nil
		}
		if req.Headers.Get("Authorization") == "Bearer sk-backup-secret-value-12345" {
			return http.StatusOK, http.Header{"Content-Type": []string{"text/event-stream"}}, streamChunks, "", nil
		}
		t.Fatalf("unauthorized credential in stream: %q", req.Headers.Get("Authorization"))
		return 0, nil, nil, "", nil
	}

	doneCh := bridge.streamDone("plugin-stream-1")
	raw, _ := json.Marshal(executorRequest{
		Model:    "keyring/gpt-4.1",
		Stream:   true,
		StreamID: "plugin-stream-1",
		Metadata: map[string]any{"caller_scope": scopeOf("client-a")},
		Payload:  []byte(`{"model":"keyring/gpt-4.1","messages":[{"role":"user","content":"hi"}]}`),
	})

	res, err := handleExecutorExecuteStream(cfg, bridge, raw)
	if err != nil {
		t.Fatalf("execute_stream failed: %v", err)
	}
	m := res.(map[string]any)
	attr := m["attribution"].(*usageAttribution)
	if attr.AuthIndex != "acct-backup" {
		t.Fatalf("expected winning attribution acct-backup, got %#v", attr)
	}

	select {
	case <-doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for async stream pump to finish")
	}

	bridge.mu.Lock()
	defer bridge.mu.Unlock()
	if len(bridge.calls) != 2 {
		t.Fatalf("expected 2 upstream stream attempts, got %d", len(bridge.calls))
	}
	emitted := bridge.emittedChunks["plugin-stream-1"]
	if len(emitted) != 25 {
		t.Fatalf("expected 25 deframed SSE events (excluding comments and [DONE]), got %d", len(emitted))
	}
	for i, ev := range emitted {
		if !bytes.HasPrefix(ev, []byte("data: ")) || !bytes.HasSuffix(ev, []byte("\n\n")) {
			t.Fatalf("event %d has invalid SSE framing: %q", i, ev)
		}
		if bytes.Contains(ev, []byte("[DONE]")) {
			t.Fatalf("event %d must not duplicate [DONE]: %q", i, ev)
		}
	}
	if closed := bridge.closedStreams["plugin-stream-1"]; closed == nil || closed.Error != "" || closed.ErrorDetail != nil {
		t.Fatalf("expected clean stream close, got %#v", closed)
	}
}

func TestExecutorStreamMidStreamErrorDoesNotSwitchAccounts(t *testing.T) {
	cfg := testCompiledConfig(t, map[string]string{"KEY_PRIMARY": "sk-primary-secret-99999"})
	bridge := newMockHostBridge()

	bridge.doStreamHandler = func(req rpcHostHTTPRequest) (int, http.Header, [][]byte, string, error) {
		return http.StatusOK, http.Header{"Content-Type": []string{"text/event-stream"}},
			[][]byte{[]byte("data: {\"id\":\"c-1\"}\n\n")},
			"upstream connection reset", nil
	}

	doneCh := bridge.streamDone("plugin-stream-err")
	raw, _ := json.Marshal(executorRequest{
		Model:    "keyring/gpt-4.1",
		Stream:   true,
		StreamID: "plugin-stream-err",
		Metadata: map[string]any{"caller_scope": scopeOf("client-a")},
		Payload:  []byte(`{"model":"keyring/gpt-4.1","messages":[]}`),
	})

	if _, err := handleExecutorExecuteStream(cfg, bridge, raw); err != nil {
		t.Fatalf("execute_stream start failed: %v", err)
	}
	select {
	case <-doneCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for stream error close")
	}

	bridge.mu.Lock()
	defer bridge.mu.Unlock()
	if len(bridge.calls) != 1 {
		t.Fatalf("mid-stream error must NOT retry/switch accounts; got %d calls", len(bridge.calls))
	}
	closed := bridge.closedStreams["plugin-stream-err"]
	if closed == nil || closed.ErrorDetail == nil || closed.ErrorDetail.Code != "stream_truncated" {
		t.Fatalf("expected stream_truncated close detail, got %#v", closed)
	}
}

func TestExecutorCountTokensEnforcesAuthZThenNotImplemented(t *testing.T) {
	cfg := testCompiledConfig(t, map[string]string{"KEY_PRIMARY": "sk-primary-secret-99999"})

	rawDenied, _ := json.Marshal(executorRequest{Model: "keyring/gpt-4.1"})
	_, err := handleExecutorCountTokens(cfg, rawDenied)
	if pe, ok := errors.AsType[*pluginError](err); !ok || pe.HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("expected 401 on missing identity, got %#v", err)
	}

	rawAllowed, _ := json.Marshal(executorRequest{
		Model:    "keyring/gpt-4.1",
		Metadata: map[string]any{"caller_scope": scopeOf("client-a")},
	})
	_, err = handleExecutorCountTokens(cfg, rawAllowed)
	if pe, ok := errors.AsType[*pluginError](err); !ok || pe.HTTPStatus != http.StatusNotImplemented || pe.Code != "not_implemented" {
		t.Fatalf("expected 501 not_implemented for authorized count_tokens, got %#v", err)
	}
}

func TestExecutePluginCallRecoversPanicAndServesIdentifier(t *testing.T) {
	// Identifier check
	rawID, err := executePluginCall("executor.identifier", nil)
	if err != nil {
		t.Fatal(err)
	}
	var idEnv struct {
		OK     bool `json:"ok"`
		Result struct {
			Identifier string `json:"identifier"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rawID, &idEnv); err != nil || !idEnv.OK || idEnv.Result.Identifier != "keyring" {
		t.Fatalf("unexpected identifier envelope: %s (%v)", rawID, err)
	}

	// Panic recovery via panicking host bridge
	cfg := testCompiledConfig(t, map[string]string{"KEY_PRIMARY": "sk-primary-secret-99999"})
	prevCfg := currentConfig.Swap(cfg)
	defer currentConfig.Store(prevCfg)
	restore := setHostBridge(hostCallFunc(func(string, any) (json.RawMessage, error) {
		panic("simulated host panic")
	}))
	defer restore()

	reqBytes, _ := json.Marshal(executorRequest{
		Model:    "keyring/gpt-4.1",
		Metadata: map[string]any{"caller_scope": scopeOf("client-a")},
		Payload:  []byte(`{"model":"keyring/gpt-4.1","messages":[]}`),
	})
	rawResp, err := executePluginCall("executor.execute", reqBytes)
	if err != nil {
		t.Fatalf("executePluginCall returned marshal error: %v", err)
	}
	var errEnv struct {
		OK    bool         `json:"ok"`
		Error *pluginError `json:"error"`
	}
	if err := json.Unmarshal(rawResp, &errEnv); err != nil || errEnv.OK || errEnv.Error == nil || errEnv.Error.Code != "keyring_panic" {
		t.Fatalf("expected recovered keyring_panic envelope, got %s (%v)", rawResp, err)
	}
}

func TestSSEDeframerMultilineAndMultiEventSingleChunk(t *testing.T) {
	var d sseDeframer
	events, done := d.feed([]byte("data: {\ndata:   \"id\": \"c1\"\ndata: }\n\ndata: {\"id\":\"c2\"}\n\ndata: [DONE]\n\n"))
	if !done {
		t.Fatal("expected sawDone=true")
	}
	if len(events) != 2 || string(events[0]) != "data: {\"id\":\"c1\"}\n\n" || string(events[1]) != "data: {\"id\":\"c2\"}\n\n" {
		t.Fatalf("unexpected events from single multi-event chunk: %q", events)
	}
}
