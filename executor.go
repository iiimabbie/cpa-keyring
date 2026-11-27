package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	pluginIdentifier  = "keyring"
	maxErrorBodyBytes = 4096
)

type pluginError struct {
	Code              string `json:"code"`
	Message           string `json:"message"`
	Retryable         bool   `json:"retryable,omitzero"`
	HTTPStatus        int    `json:"http_status,omitzero"`
	RetryAfterSeconds int    `json:"retry_after_seconds,omitzero"`
	CredentialScoped  bool   `json:"credential_scoped,omitzero"`
}

func (e *pluginError) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

func newPluginError(code, message string, httpStatus int) *pluginError {
	return &pluginError{
		Code:       code,
		Message:    message,
		HTTPStatus: httpStatus,
	}
}

type usageAttribution struct {
	AuthIndex string `json:"auth_index,omitempty"`
	AuthType  string `json:"auth_type,omitempty"`
	Source    string `json:"source,omitempty"`
}

func attributionFor(acct compiledAccount) *usageAttribution {
	return &usageAttribution{
		AuthIndex: acct.ID,
		AuthType:  "api_key",
		Source:    acct.Name,
	}
}

type hostBridge interface {
	call(method string, payload any) (json.RawMessage, error)
}

type hostCallFunc func(method string, payload any) (json.RawMessage, error)

func (f hostCallFunc) call(method string, payload any) (json.RawMessage, error) {
	return f(method, payload)
}

type executorRequest struct {
	Model           string         `json:"Model"`
	Format          string         `json:"Format"`
	Stream          bool           `json:"Stream"`
	Headers         http.Header    `json:"Headers"`
	OriginalRequest []byte         `json:"OriginalRequest"`
	SourceFormat    string         `json:"SourceFormat"`
	Payload         []byte         `json:"Payload"`
	Metadata        map[string]any `json:"Metadata"`
	StreamID        string         `json:"stream_id"`
	HostCallbackID  string         `json:"host_callback_id"`
}

type modelRouteRequest struct {
	RequestedModel string `json:"RequestedModel"`
}

type rpcHostHTTPRequest struct {
	HostCallbackID string      `json:"host_callback_id,omitempty"`
	OperationID    string      `json:"operation_id,omitempty"`
	Method         string      `json:"method,omitempty"`
	URL            string      `json:"url,omitempty"`
	Headers        http.Header `json:"headers,omitempty"`
	Body           []byte      `json:"body,omitempty"`
}

type rpcHostHTTPResponse struct {
	StatusCode int         `json:"StatusCode"`
	Headers    http.Header `json:"Headers"`
	Body       []byte      `json:"Body"`
}

type rpcHostHTTPStreamResponse struct {
	StatusCode int         `json:"status_code"`
	Headers    http.Header `json:"headers,omitempty"`
	StreamID   string      `json:"stream_id,omitempty"`
}

type rpcHostHTTPStreamReadResponse struct {
	Payload []byte `json:"payload,omitempty"`
	Error   string `json:"error,omitempty"`
	Done    bool   `json:"done,omitzero"`
}

type rpcHostHTTPOperationOpenResponse struct {
	OperationID string `json:"operation_id"`
}

type rpcStreamEmitRequest struct {
	StreamID    string       `json:"stream_id"`
	Payload     []byte       `json:"payload,omitempty"`
	Error       string       `json:"error,omitempty"`
	ErrorDetail *pluginError `json:"error_detail,omitempty"`
}

type rpcStreamCloseRequest struct {
	StreamID    string       `json:"stream_id"`
	Error       string       `json:"error,omitempty"`
	ErrorDetail *pluginError `json:"error_detail,omitempty"`
}

type runtimeLifecycle struct {
	quiescing atomic.Bool
	mu        sync.Mutex
	activeOps map[string]func()
	streamWG  sync.WaitGroup
}

func newRuntimeLifecycle() *runtimeLifecycle {
	return &runtimeLifecycle{
		activeOps: make(map[string]func()),
	}
}

func (l *runtimeLifecycle) reset() {
	l.quiescing.Store(false)
}

func (l *runtimeLifecycle) registerOp(id string, cancel func()) {
	if id == "" || cancel == nil {
		return
	}
	l.mu.Lock()
	l.activeOps[id] = cancel
	l.mu.Unlock()
}

func (l *runtimeLifecycle) unregisterOp(id string) {
	if id == "" {
		return
	}
	l.mu.Lock()
	delete(l.activeOps, id)
	l.mu.Unlock()
}

func (l *runtimeLifecycle) quiesce(waitTimeout time.Duration) {
	l.quiescing.Store(true)
	l.mu.Lock()
	cancels := make([]func(), 0, len(l.activeOps))
	for _, cancel := range l.activeOps {
		cancels = append(cancels, cancel)
	}
	clear(l.activeOps)
	l.mu.Unlock()

	for _, cancel := range cancels {
		cancel()
	}

	if waitTimeout <= 0 {
		return
	}
	done := make(chan struct{})
	go func() {
		l.streamWG.Wait()
		close(done)
	}()
	timer := time.NewTimer(waitTimeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

var lifecycle = newRuntimeLifecycle()

type authzDecision struct {
	alias    compiledAlias
	accounts []compiledAccount
}

func handleModelRoute(cfg *compiledConfig, raw []byte) (any, error) {
	var req modelRouteRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	if cfg.matchesProtectedPrefix(req.RequestedModel) {
		return map[string]any{
			"Handled":    true,
			"TargetKind": "self",
			"Reason":     "keyring protected alias namespace",
		}, nil
	}
	return map[string]any{"Handled": false}, nil
}

func authorizeExecution(cfg *compiledConfig, req executorRequest) (authzDecision, *pluginError) {
	// Strictly require host-authenticated caller_scope from Metadata; never inspect RequestHeaders.
	scope, _ := req.Metadata["caller_scope"].(string)
	scope = strings.ToLower(strings.TrimSpace(scope))
	if scope == "" {
		return authzDecision{}, newPluginError("request_scoped", "keyring: caller identity is required", http.StatusUnauthorized)
	}

	rule, ok := cfg.policy(scope)
	if !ok {
		return authzDecision{}, newPluginError("request_scoped", "keyring: caller has no binding policy", http.StatusForbidden)
	}

	canonical, hasSuffix := normalizeModelName(req.Model)
	if hasSuffix {
		return authzDecision{}, newPluginError("request_scoped", "keyring: thinking suffixes are not supported on protected aliases", http.StatusBadRequest)
	}

	alias, ok := cfg.aliasesByID[canonical]
	if !ok || !rule.allowsAlias(alias.ID) {
		return authzDecision{}, newPluginError("request_scoped", "keyring: model alias is not allowed", http.StatusForbidden)
	}

	if len(rule.AccountIDs) == 0 {
		return authzDecision{}, newPluginError("request_scoped", "keyring: no upstream account is bound to this caller", http.StatusForbidden)
	}

	eligible := cfg.authorizedAccountsFor(rule)
	if len(eligible) == 0 || cfg.chatCompletionsURL == "" {
		return authzDecision{}, newPluginError("auth_unavailable", "keyring: no authorized upstream account is currently available", http.StatusServiceUnavailable)
	}

	return authzDecision{
		alias:    alias,
		accounts: eligible,
	}, nil
}

func rewriteChatCompletionsBody(req executorRequest, upstreamModel string, stream bool) ([]byte, *pluginError) {
	raw := req.Payload
	if len(raw) == 0 {
		raw = req.OriginalRequest
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, newPluginError("request_scoped", "keyring: empty request payload", http.StatusBadRequest)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return nil, newPluginError("request_scoped", "keyring: request payload must be a JSON object", http.StatusBadRequest)
	}
	modelBytes, err := json.Marshal(upstreamModel)
	if err != nil {
		return nil, newPluginError("executor_error", "keyring: failed to encode upstream model", http.StatusInternalServerError)
	}
	obj["model"] = modelBytes
	if stream {
		obj["stream"] = json.RawMessage("true")
	} else {
		obj["stream"] = json.RawMessage("false")
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return nil, newPluginError("executor_error", "keyring: failed to encode request payload", http.StatusInternalServerError)
	}
	return out, nil
}

func buildUpstreamHeaders(acct compiledAccount, apiKey string, stream bool) http.Header {
	h := make(http.Header, len(acct.Headers)+3)
	h.Set("Content-Type", "application/json")
	if stream {
		h.Set("Accept", "text/event-stream")
	} else {
		h.Set("Accept", "application/json")
	}
	h.Set("Authorization", "Bearer "+apiKey)
	for k, v := range acct.Headers {
		h.Set(k, v)
	}
	return h
}

func filterPassthroughHeaders(src http.Header) http.Header {
	if len(src) == 0 {
		return http.Header{"Content-Type": []string{"application/json"}}
	}
	out := make(http.Header)
	if ct := strings.TrimSpace(src.Get("Content-Type")); ct != "" {
		out.Set("Content-Type", ct)
	} else {
		out.Set("Content-Type", "application/json")
	}
	for _, key := range []string{"X-Request-Id", "Openai-Processing-Ms", "X-Ratelimit-Limit-Requests", "X-Ratelimit-Remaining-Requests"} {
		if v := src.Get(key); v != "" {
			out.Set(key, v)
		}
	}
	return out
}

func isRetryableUpstreamStatus(status int) bool {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests,
		http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func parseRetryAfterSeconds(headers http.Header) int {
	if len(headers) == 0 {
		return 0
	}
	raw := strings.TrimSpace(headers.Get("Retry-After"))
	if raw == "" {
		return 0
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
		return secs
	}
	if ts, err := http.ParseTime(raw); err == nil {
		if d := time.Until(ts); d > 0 {
			return int(d.Seconds()) + 1
		}
	}
	return 0
}

func upstreamHTTPError(status int, headers http.Header, body []byte, apiKey string) *pluginError {
	code := "upstream_error"
	retryable := isRetryableUpstreamStatus(status)
	switch {
	case status == http.StatusTooManyRequests:
		code = "transient_rate_limit"
	case status >= 400 && status < 500 && status != http.StatusUnauthorized && status != http.StatusForbidden:
		code = "request_scoped"
	}

	detail := extractUpstreamErrorMessage(body, apiKey)
	msg := fmt.Sprintf("keyring: upstream returned HTTP %d", status)
	if detail != "" {
		msg += ": " + detail
	}
	return &pluginError{
		Code:              code,
		Message:           msg,
		Retryable:         retryable,
		HTTPStatus:        status,
		RetryAfterSeconds: parseRetryAfterSeconds(headers),
	}
}

func extractUpstreamErrorMessage(body []byte, secret string) string {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return ""
	}
	var parsed struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
		Message string `json:"message"`
	}
	text := ""
	if json.Unmarshal(trimmed, &parsed) == nil {
		text = cmp.Or(strings.TrimSpace(parsed.Error.Message), strings.TrimSpace(parsed.Message))
	}
	if text == "" {
		text = string(trimmed)
	}
	if secret != "" {
		text = strings.ReplaceAll(text, secret, "[redacted]")
	}
	text = strings.Join(strings.Fields(text), " ")
	if len(text) > 256 {
		text = text[:256] + "..."
	}
	return text
}

func openHostOperation(bridge hostBridge, hostCallbackID string, timeout time.Duration) (opID string, cleanup func(), timedOut *atomic.Bool, err error) {
	raw, err := bridge.call("host.http.operation_open", map[string]any{
		"host_callback_id": hostCallbackID,
	})
	if err != nil {
		return "", func() {}, new(atomic.Bool), err
	}
	var resp rpcHostHTTPOperationOpenResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", func() {}, new(atomic.Bool), err
	}
	opID = strings.TrimSpace(resp.OperationID)
	if opID == "" {
		return "", func() {}, new(atomic.Bool), fmt.Errorf("host returned empty operation_id")
	}

	timedOut = new(atomic.Bool)
	var cancelOnce sync.Once
	cancelOp := func() {
		cancelOnce.Do(func() {
			_, _ = bridge.call("host.http.cancel", map[string]any{
				"host_callback_id": hostCallbackID,
				"operation_id":     opID,
			})
		})
	}
	lifecycle.registerOp(opID, cancelOp)

	var timer *time.Timer
	if timeout > 0 {
		timer = time.AfterFunc(timeout, func() {
			timedOut.Store(true)
			cancelOp()
		})
	}

	cleanup = func() {
		if timer != nil {
			timer.Stop()
		}
		lifecycle.unregisterOp(opID)
	}
	return opID, cleanup, timedOut, nil
}

func handleExecutorExecute(cfg *compiledConfig, bridge hostBridge, raw []byte) (any, error) {
	var req executorRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, newPluginError("request_scoped", "keyring: invalid execute request", http.StatusBadRequest)
	}
	decision, authErr := authorizeExecution(cfg, req)
	if authErr != nil {
		return nil, authErr
	}
	body, bodyErr := rewriteChatCompletionsBody(req, decision.alias.UpstreamModel, false)
	if bodyErr != nil {
		return nil, bodyErr
	}
	if bridge == nil {
		return nil, newPluginError("executor_error", "keyring: host HTTP bridge is unavailable", http.StatusBadGateway)
	}

	var lastErr *pluginError
	for _, acct := range decision.accounts {
		if lifecycle.quiescing.Load() {
			return nil, newPluginError("plugin_quiesced", "keyring: plugin is shutting down", http.StatusServiceUnavailable)
		}
		apiKey, ok := acct.resolveAPIKey(cfg.lookupEnv)
		if !ok {
			continue
		}

		opID, cleanupOp, timedOut, opErr := openHostOperation(bridge, req.HostCallbackID, cfg.timeout)
		if opErr != nil {
			lastErr = newPluginError("transient_transport", fmt.Sprintf("keyring: host operation failed: %v", opErr), http.StatusBadGateway)
			continue
		}

		respRaw, callErr := bridge.call("host.http.do", rpcHostHTTPRequest{
			HostCallbackID: req.HostCallbackID,
			OperationID:    opID,
			Method:         http.MethodPost,
			URL:            cfg.chatCompletionsURL,
			Headers:        buildUpstreamHeaders(acct, apiKey, false),
			Body:           body,
		})
		cleanupOp()

		if callErr != nil {
			if timedOut.Load() {
				lastErr = newPluginError("transient_transport", "keyring: upstream request timed out", http.StatusGatewayTimeout)
			} else {
				lastErr = newPluginError("transient_transport", sanitizeErrorText(callErr.Error(), apiKey), http.StatusBadGateway)
			}
			continue
		}

		var httpResp rpcHostHTTPResponse
		if err := json.Unmarshal(respRaw, &httpResp); err != nil {
			lastErr = newPluginError("upstream_error", "keyring: failed to decode upstream response", http.StatusBadGateway)
			continue
		}

		if httpResp.StatusCode >= 200 && httpResp.StatusCode < 300 {
			return map[string]any{
				"Payload":     httpResp.Body,
				"Headers":     filterPassthroughHeaders(httpResp.Headers),
				"attribution": attributionFor(acct),
			}, nil
		}

		httpErr := upstreamHTTPError(httpResp.StatusCode, httpResp.Headers, httpResp.Body, apiKey)
		if !httpErr.Retryable {
			return nil, httpErr
		}
		lastErr = httpErr
	}

	if lastErr != nil {
		return nil, lastErr
	}
	return nil, newPluginError("auth_unavailable", "keyring: no authorized upstream account is currently available", http.StatusServiceUnavailable)
}

func handleExecutorExecuteStream(cfg *compiledConfig, bridge hostBridge, raw []byte) (any, error) {
	var req executorRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, newPluginError("request_scoped", "keyring: invalid execute_stream request", http.StatusBadRequest)
	}
	pluginStreamID := strings.TrimSpace(req.StreamID)
	if pluginStreamID == "" {
		return nil, newPluginError("executor_error", "keyring: stream_id is required for execute_stream", http.StatusInternalServerError)
	}
	decision, authErr := authorizeExecution(cfg, req)
	if authErr != nil {
		return nil, authErr
	}
	body, bodyErr := rewriteChatCompletionsBody(req, decision.alias.UpstreamModel, true)
	if bodyErr != nil {
		return nil, bodyErr
	}
	if bridge == nil {
		return nil, newPluginError("executor_error", "keyring: host HTTP bridge is unavailable", http.StatusBadGateway)
	}

	type openedStream struct {
		acct             compiledAccount
		apiKey           string
		upstreamStreamID string
		cleanupOp        func()
		timedOut         *atomic.Bool
	}

	var winner *openedStream
	var lastErr *pluginError

	// Open upstream stream synchronously so AuthZ, pre-first-chunk retries,
	// HTTP status codes, and winning UsageAttribution resolve before returning
	// (preventing CPA's 16-chunk streamBridge buffer deadlock).
	for _, acct := range decision.accounts {
		if lifecycle.quiescing.Load() {
			return nil, newPluginError("plugin_quiesced", "keyring: plugin is shutting down", http.StatusServiceUnavailable)
		}
		apiKey, ok := acct.resolveAPIKey(cfg.lookupEnv)
		if !ok {
			continue
		}

		opID, cleanupOp, timedOut, opErr := openHostOperation(bridge, req.HostCallbackID, cfg.timeout)
		if opErr != nil {
			lastErr = newPluginError("transient_transport", fmt.Sprintf("keyring: host operation failed: %v", opErr), http.StatusBadGateway)
			continue
		}

		respRaw, callErr := bridge.call("host.http.do_stream", rpcHostHTTPRequest{
			HostCallbackID: req.HostCallbackID,
			OperationID:    opID,
			Method:         http.MethodPost,
			URL:            cfg.chatCompletionsURL,
			Headers:        buildUpstreamHeaders(acct, apiKey, true),
			Body:           body,
		})
		if callErr != nil {
			cleanupOp()
			if timedOut.Load() {
				lastErr = newPluginError("transient_transport", "keyring: upstream stream timed out", http.StatusGatewayTimeout)
			} else {
				lastErr = newPluginError("transient_transport", sanitizeErrorText(callErr.Error(), apiKey), http.StatusBadGateway)
			}
			continue
		}

		var streamResp rpcHostHTTPStreamResponse
		if err := json.Unmarshal(respRaw, &streamResp); err != nil {
			cleanupOp()
			lastErr = newPluginError("upstream_error", "keyring: failed to decode upstream stream response", http.StatusBadGateway)
			continue
		}

		if streamResp.StatusCode >= 200 && streamResp.StatusCode < 300 && strings.TrimSpace(streamResp.StreamID) != "" {
			winner = &openedStream{
				acct:             acct,
				apiKey:           apiKey,
				upstreamStreamID: strings.TrimSpace(streamResp.StreamID),
				cleanupOp:        cleanupOp,
				timedOut:         timedOut,
			}
			break
		}

		errBody := readBoundedStreamError(bridge, strings.TrimSpace(streamResp.StreamID))
		closeHostHTTPStream(bridge, strings.TrimSpace(streamResp.StreamID))
		cleanupOp()

		if streamResp.StatusCode >= 200 && streamResp.StatusCode < 300 {
			lastErr = newPluginError("upstream_error", "keyring: upstream stream missing stream_id", http.StatusBadGateway)
			continue
		}
		httpErr := upstreamHTTPError(streamResp.StatusCode, streamResp.Headers, errBody, apiKey)
		if !httpErr.Retryable {
			return nil, httpErr
		}
		lastErr = httpErr
	}

	if winner == nil {
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, newPluginError("auth_unavailable", "keyring: no authorized upstream account is currently available", http.StatusServiceUnavailable)
	}

	lifecycle.streamWG.Go(func() {
		defer winner.cleanupOp()
		defer closeHostHTTPStream(bridge, winner.upstreamStreamID)
		defer func() {
			if recovered := recover(); recovered != nil {
				closePluginStream(bridge, pluginStreamID, newPluginError("stream_truncated", fmt.Sprintf("keyring: stream panic: %v", recovered), http.StatusBadGateway))
			}
		}()
		pumpUpstreamSSE(bridge, winner.upstreamStreamID, pluginStreamID, winner.apiKey, winner.timedOut)
	})

	return map[string]any{
		"headers":     http.Header{"Content-Type": []string{"text/event-stream"}},
		"attribution": attributionFor(winner.acct),
	}, nil
}

func handleExecutorCountTokens(cfg *compiledConfig, raw []byte) (any, error) {
	var req executorRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, newPluginError("request_scoped", "keyring: invalid count_tokens request", http.StatusBadRequest)
	}
	if _, authErr := authorizeExecution(cfg, req); authErr != nil {
		return nil, authErr
	}
	return nil, newPluginError("not_implemented", "keyring: count_tokens is not supported for OpenAI-compatible aliases", http.StatusNotImplemented)
}

func pumpUpstreamSSE(bridge hostBridge, upstreamStreamID, pluginStreamID, apiKey string, timedOut *atomic.Bool) {
	var deframer sseDeframer
	for {
		raw, err := bridge.call("host.http.stream_read", map[string]any{"stream_id": upstreamStreamID})
		if err != nil {
			status := http.StatusBadGateway
			msg := sanitizeErrorText(err.Error(), apiKey)
			if timedOut != nil && timedOut.Load() {
				status = http.StatusGatewayTimeout
				msg = "keyring: upstream stream timed out"
			}
			closePluginStream(bridge, pluginStreamID, newPluginError("stream_truncated", msg, status))
			return
		}
		var chunk rpcHostHTTPStreamReadResponse
		if err := json.Unmarshal(raw, &chunk); err != nil {
			closePluginStream(bridge, pluginStreamID, newPluginError("stream_truncated", "keyring: invalid upstream stream chunk", http.StatusBadGateway))
			return
		}
		if chunk.Error != "" {
			status := http.StatusBadGateway
			msg := sanitizeErrorText(chunk.Error, apiKey)
			if timedOut != nil && timedOut.Load() {
				status = http.StatusGatewayTimeout
				msg = "keyring: upstream stream timed out"
			}
			closePluginStream(bridge, pluginStreamID, newPluginError("stream_truncated", msg, status))
			return
		}
		if len(chunk.Payload) > 0 {
			events, sawDone := deframer.feed(chunk.Payload)
			for _, ev := range events {
				if err := emitPluginStreamChunk(bridge, pluginStreamID, ev); err != nil {
					return
				}
			}
			if sawDone {
				closePluginStream(bridge, pluginStreamID, nil)
				return
			}
		}
		if chunk.Done {
			events, _ := deframer.flush()
			for _, ev := range events {
				if err := emitPluginStreamChunk(bridge, pluginStreamID, ev); err != nil {
					return
				}
			}
			closePluginStream(bridge, pluginStreamID, nil)
			return
		}
	}
}

func readBoundedStreamError(bridge hostBridge, upstreamStreamID string) []byte {
	if upstreamStreamID == "" {
		return nil
	}
	var buf bytes.Buffer
	for buf.Len() < maxErrorBodyBytes {
		raw, err := bridge.call("host.http.stream_read", map[string]any{"stream_id": upstreamStreamID})
		if err != nil {
			break
		}
		var chunk rpcHostHTTPStreamReadResponse
		if json.Unmarshal(raw, &chunk) != nil {
			break
		}
		if len(chunk.Payload) > 0 {
			remaining := maxErrorBodyBytes - buf.Len()
			if len(chunk.Payload) > remaining {
				buf.Write(chunk.Payload[:remaining])
			} else {
				buf.Write(chunk.Payload)
			}
		}
		if chunk.Done || chunk.Error != "" {
			break
		}
	}
	return buf.Bytes()
}

func closeHostHTTPStream(bridge hostBridge, upstreamStreamID string) {
	if bridge == nil || upstreamStreamID == "" {
		return
	}
	_, _ = bridge.call("host.http.stream_close", map[string]any{"stream_id": upstreamStreamID})
}

func emitPluginStreamChunk(bridge hostBridge, pluginStreamID string, payload []byte) error {
	_, err := bridge.call("host.stream.emit", rpcStreamEmitRequest{
		StreamID: pluginStreamID,
		Payload:  payload,
	})
	return err
}

func closePluginStream(bridge hostBridge, pluginStreamID string, detail *pluginError) {
	req := rpcStreamCloseRequest{StreamID: pluginStreamID}
	if detail != nil {
		req.Error = detail.Message
		req.ErrorDetail = detail
	}
	_, _ = bridge.call("host.stream.close", req)
}

func sanitizeErrorText(text, secret string) string {
	out := strings.TrimSpace(text)
	if secret != "" {
		out = strings.ReplaceAll(out, secret, "[redacted]")
	}
	if out == "" {
		return "keyring: upstream request failed"
	}
	return out
}

// sseDeframer buffers arbitrary byte chunks from an OpenAI-compatible SSE stream
// and emits one canonical "data: <payload>\n\n" frame per non-[DONE] SSE event.
// Keeping the "data: " prefix satisfies CPA cross-format translators (Claude,
// Responses, Gemini) as well as CPA's same-format OpenAI deframer; stopping on
// [DONE] avoids duplicating the [DONE] tail CPA emits on stream close.
type sseDeframer struct {
	buf  []byte
	done bool
}

func (d *sseDeframer) feed(chunk []byte) (events [][]byte, sawDone bool) {
	if d.done || len(chunk) == 0 {
		return nil, d.done
	}
	normalized := bytes.ReplaceAll(chunk, []byte("\r\n"), []byte("\n"))
	normalized = bytes.ReplaceAll(normalized, []byte("\r"), []byte("\n"))
	d.buf = append(d.buf, normalized...)

	for {
		frame, rest, ok := bytes.Cut(d.buf, []byte("\n\n"))
		if !ok {
			break
		}
		ev, isDone := parseSSEEventFrame(frame)
		d.buf = append(d.buf[:0], rest...)
		if isDone {
			d.done = true
			d.buf = nil
			return events, true
		}
		if len(ev) > 0 {
			events = append(events, ev)
		}
	}
	return events, false
}

func (d *sseDeframer) flush() (events [][]byte, sawDone bool) {
	if d.done || len(bytes.TrimSpace(d.buf)) == 0 {
		d.buf = nil
		return nil, d.done
	}
	frame := d.buf
	d.buf = nil
	ev, isDone := parseSSEEventFrame(frame)
	if isDone {
		d.done = true
		return nil, true
	}
	if len(ev) > 0 {
		return [][]byte{ev}, false
	}
	return nil, false
}

func parseSSEEventFrame(frame []byte) (payload []byte, isDone bool) {
	var dataLines [][]byte
	for line := range bytes.SplitSeq(frame, []byte("\n")) {
		if len(line) == 0 || line[0] == ':' {
			continue
		}
		if after, ok := bytes.CutPrefix(line, []byte("data:")); ok {
			if len(after) > 0 && after[0] == ' ' {
				after = after[1:]
			}
			dataLines = append(dataLines, after)
		}
	}
	if len(dataLines) == 0 {
		return nil, false
	}
	joined := bytes.TrimSpace(bytes.Join(dataLines, []byte("\n")))
	if len(joined) == 0 {
		return nil, false
	}
	if bytes.Equal(joined, []byte("[DONE]")) {
		return nil, true
	}
	if bytes.ContainsRune(joined, '\n') {
		var compacted bytes.Buffer
		if json.Compact(&compacted, joined) == nil {
			joined = compacted.Bytes()
		}
	}
	var out bytes.Buffer
	for line := range bytes.SplitSeq(joined, []byte("\n")) {
		out.WriteString("data: ")
		out.Write(line)
		out.WriteByte('\n')
	}
	out.WriteByte('\n')
	return out.Bytes(), false
}

func toPluginError(err error) *pluginError {
	if err == nil {
		return nil
	}
	if pe, ok := errors.AsType[*pluginError](err); ok && pe != nil {
		return pe
	}
	return newPluginError("keyring_error", err.Error(), http.StatusInternalServerError)
}
