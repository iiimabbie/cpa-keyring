package main

/*
#include <stdint.h>
#include <stdlib.h>
typedef struct { void* ptr; size_t len; } cliproxy_buffer;
typedef struct { uint32_t abi_version; void* host_ctx; void* call; void* free_buffer; } cliproxy_host_api;
typedef int (*call_fn)(char*, uint8_t*, size_t, cliproxy_buffer*);
typedef void (*free_fn)(void*, size_t);
typedef void (*shutdown_fn)(void);
typedef struct { uint32_t abi_version; call_fn call; free_fn free_buffer; shutdown_fn shutdown; } cliproxy_plugin_api;
extern int cliproxyPluginCall(char*, uint8_t*, size_t, cliproxy_buffer*);
extern void cliproxyPluginFree(void*, size_t);
extern void cliproxyPluginShutdown(void);
*/
import "C"
import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"unsafe"
)

//export cliproxy_plugin_init
func cliproxy_plugin_init(_ *C.cliproxy_host_api, p *C.cliproxy_plugin_api) C.int {
	if p == nil {
		return 1
	}
	p.abi_version = 1
	p.call = C.call_fn(C.cliproxyPluginCall)
	p.free_buffer = C.free_fn(C.cliproxyPluginFree)
	p.shutdown = C.shutdown_fn(C.cliproxyPluginShutdown)
	return 0
}

//export cliproxyPluginCall
func cliproxyPluginCall(method *C.char, req *C.uint8_t, n C.size_t, out *C.cliproxy_buffer) (rc C.int) {
	if method == nil || out == nil {
		return 1
	}
	out.ptr = nil
	out.len = 0
	defer func() {
		if r := recover(); r != nil {
			log.Printf("keyring: panic in %s: %v", C.GoString(method), r)
			envelope := map[string]any{"ok": false, "error": map[string]string{"code": "keyring_panic", "message": fmt.Sprintf("internal error: %v", r)}}
			if b, e := json.Marshal(envelope); e == nil {
				out.ptr = C.CBytes(b)
				out.len = C.size_t(len(b))
				rc = 0
			} else {
				rc = 1
			}
		}
	}()
	var raw []byte
	if req != nil && n > 0 {
		raw = C.GoBytes(unsafe.Pointer(req), C.int(n))
	}
	result, err := dispatch(C.GoString(method), raw)
	var envelope any
	if err != nil {
		log.Printf("keyring: %v", err)
		envelope = map[string]any{"ok": false, "error": map[string]string{"code": "keyring_error", "message": err.Error()}}
	} else {
		envelope = map[string]any{"ok": true, "result": result}
	}
	b, e := json.Marshal(envelope)
	if e != nil {
		return 1
	}
	out.ptr = C.CBytes(b)
	out.len = C.size_t(len(b))
	return 0
}

//export cliproxyPluginFree
func cliproxyPluginFree(ptr unsafe.Pointer, _ C.size_t) { C.free(ptr) }

//export cliproxyPluginShutdown
func cliproxyPluginShutdown() {}
func main()                   {}
type interceptReq struct {
	CallerScope    string
	Model          string
	RequestedModel string
	Metadata       map[string]any
}

func (r interceptReq) scope() string {
	if r.CallerScope != "" {
		return r.CallerScope
	}
	s, _ := r.Metadata["caller_scope"].(string)
	return s
}

func terminateJSON(status int, errType, code, msg string) map[string]any {
	b, _ := json.Marshal(map[string]any{"error": map[string]any{"message": msg, "type": errType, "code": code}})
	return map[string]any{
		"Terminate":       true,
		"StatusCode":      status,
		"ResponseHeaders": http.Header{"Content-Type": []string{"application/json"}},
		"ResponseBody":    b,
	}
}

func dispatch(method string, raw []byte) (any, error) {
	switch method {
	case "plugin.register", "plugin.reconfigure":
		if err := configure(raw); err != nil {
			return nil, err
		}
		return map[string]any{"schema_version": 6, "metadata": map[string]any{"Name": "keyring", "Version": version, "Author": "iiimabbie", "GitHubRepository": "https://github.com/iiimabbie/cpa-keyring", "ConfigFields": []any{map[string]any{"Name": "keys", "Type": "array", "Description": "Per caller scope rules"}}}, "capabilities": map[string]bool{"scheduler": true, "scheduler_across_priorities": true, "request_interceptor": true, "response_interceptor": true, "management_api": true}}, nil
	case "scheduler.pick":
		var req struct {
			Options    struct{ Metadata map[string]any }
			Candidates []candidate
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		s, _ := req.Options.Metadata["caller_scope"].(string)
		if !validScope(s) {
			if hasRule(func(r rule) bool { return len(r.Auths) > 0 }) {
				return rejectPick(401, "missing_caller_scope", "keyring: caller identity is unavailable"), nil
			}
			return map[string]any{"Handled": false}, nil
		}
		if r, ok := policy(s); ok {
			return pick(r, req.Candidates), nil
		}
		return map[string]any{"Handled": false}, nil
	case "request.intercept_before":
		var req interceptReq
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		scope := req.scope()
		if !validScope(scope) {
			if hasRule(func(r rule) bool { return len(r.Allow) > 0 || len(r.Deny) > 0 }) {
				return terminateJSON(401, "authentication_error", "missing_caller_scope", "keyring: caller identity is unavailable"), nil
			}
			return map[string]any{}, nil
		}
		model := req.RequestedModel
		if model == "" {
			model = req.Model
		}
		if r, ok := policy(scope); ok && !allowed(r, model) {
			return terminateJSON(403, "permission_error", "model_not_allowed", fmt.Sprintf("keyring: model %q is not allowed", model)), nil
		}
		return map[string]any{}, nil
	case "request.intercept_after":
		var req interceptReq
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		scope := req.scope()
		if !validScope(scope) {
			if hasRule(func(r rule) bool { return len(r.Auths) > 0 }) {
				return terminateJSON(401, "authentication_error", "missing_caller_scope", "keyring: caller identity is unavailable"), nil
			}
			return map[string]any{}, nil
		}
		if r, ok := policy(scope); ok && len(r.Auths) > 0 {
			selected, _ := req.Metadata["selected_auth_id"].(string)
			if selected == "" {
				return terminateJSON(403, "permission_error", "selected_auth_unavailable", "keyring: selected upstream credential is unavailable"), nil
			}
			if !authAllowed(r, selected, selected) {
				return terminateJSON(403, "permission_error", "auth_not_allowed", fmt.Sprintf("keyring: upstream credential %q is not allowed", selected)), nil
			}
		}
		return map[string]any{}, nil
	case "response.intercept_after":
		var req struct {
			Model, RequestedModel string
			RequestHeaders        http.Header
			Metadata              map[string]any
			Body                  []byte
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		if req.Model != "" || req.RequestedModel != "" {
			return map[string]any{}, nil
		}
		scope, _ := req.Metadata["caller_scope"].(string)
		if scope == "" {
			scope = headersScope(req.RequestHeaders)
		}
		if r, ok := policy(scope); ok {
			body, valid, err := filterList(req.Body, r)
			if err != nil {
				return nil, err
			}
			if valid {
				return map[string]any{"Body": body}, nil
			}
		}
		return map[string]any{}, nil
	case "management.register":
		return map[string]any{"Resources": []any{map[string]any{"Path": "/open", "Menu": "Keyring", "Description": "Manage client key policies"}}}, nil
	case "management.handle":
		return map[string]any{"StatusCode": 200, "Headers": http.Header{"Content-Type": []string{"text/html; charset=utf-8"}, "Cache-Control": []string{"no-store"}}, "Body": []byte(page)}, nil
	default:
		return nil, fmt.Errorf("unsupported method %s", method)
	}
}
