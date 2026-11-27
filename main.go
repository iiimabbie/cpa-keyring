package main

/*
#include <stdint.h>
#include <stdlib.h>

typedef struct { void* ptr; size_t len; } cliproxy_buffer;
typedef int (*cliproxy_host_call_fn)(void*, const char*, const uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_host_free_fn)(void*, size_t);
typedef struct {
	uint32_t abi_version;
	void* host_ctx;
	cliproxy_host_call_fn call;
	cliproxy_host_free_fn free_buffer;
} cliproxy_host_api;

typedef int (*call_fn)(char*, uint8_t*, size_t, cliproxy_buffer*);
typedef void (*free_fn)(void*, size_t);
typedef void (*shutdown_fn)(void);
typedef struct { uint32_t abi_version; call_fn call; free_fn free_buffer; shutdown_fn shutdown; } cliproxy_plugin_api;

extern int cliproxyPluginCall(char*, uint8_t*, size_t, cliproxy_buffer*);
extern void cliproxyPluginFree(void*, size_t);
extern void cliproxyPluginShutdown(void);

static const cliproxy_host_api* stored_host;

static void store_host_api(const cliproxy_host_api* host) {
	stored_host = host;
}

static int call_host_api(const char* method, const uint8_t* req, size_t req_len, cliproxy_buffer* resp) {
	if (stored_host == NULL || stored_host->call == NULL) {
		return 1;
	}
	return stored_host->call(stored_host->host_ctx, method, req, req_len, resp);
}

static void free_host_buffer(void* ptr, size_t len) {
	if (stored_host != NULL && stored_host->free_buffer != NULL && ptr != NULL) {
		stored_host->free_buffer(ptr, len);
	}
}
*/
import "C"

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"runtime"
	"sync"
	"time"
	"unsafe"
)

func lookupProcessEnv(name string) (string, bool) {
	if runtime.GOOS == "windows" {
		return os.LookupEnv(name)
	}
	cName := C.CString(name)
	defer C.free(unsafe.Pointer(cName))
	val := C.getenv(cName)
	if val == nil {
		return "", false
	}
	return C.GoString(val), true
}

const resourceCSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'"

var (
	hostBridgeMu     sync.RWMutex
	activeHostBridge hostBridge = hostCallFunc(callHostCGO)
)

func getHostBridge() hostBridge {
	hostBridgeMu.RLock()
	b := activeHostBridge
	hostBridgeMu.RUnlock()
	return b
}

func setHostBridge(b hostBridge) (restore func()) {
	hostBridgeMu.Lock()
	prev := activeHostBridge
	activeHostBridge = b
	hostBridgeMu.Unlock()
	return func() {
		hostBridgeMu.Lock()
		activeHostBridge = prev
		hostBridgeMu.Unlock()
	}
}

func callHostCGO(method string, payload any) (json.RawMessage, error) {
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal host callback %s: %w", method, err)
	}
	cMethod := C.CString(method)
	defer C.free(unsafe.Pointer(cMethod))

	var reqPtr *C.uint8_t
	if len(rawPayload) > 0 {
		cPayload := C.CBytes(rawPayload)
		if cPayload == nil {
			return nil, fmt.Errorf("allocate host callback %s", method)
		}
		defer C.free(cPayload)
		reqPtr = (*C.uint8_t)(cPayload)
	}

	var resp C.cliproxy_buffer
	rc := C.call_host_api(cMethod, reqPtr, C.size_t(len(rawPayload)), &resp)
	var rawResp []byte
	if resp.ptr != nil && resp.len > 0 {
		rawResp = C.GoBytes(resp.ptr, C.int(resp.len))
	}
	if resp.ptr != nil {
		C.free_host_buffer(resp.ptr, resp.len)
	}
	if len(rawResp) == 0 {
		return nil, fmt.Errorf("host callback %s returned empty response (code=%d)", method, int(rc))
	}
	var env struct {
		OK     bool            `json:"ok"`
		Result json.RawMessage `json:"result,omitempty"`
		Error  *pluginError    `json:"error,omitempty"`
	}
	if err := json.Unmarshal(rawResp, &env); err != nil {
		return nil, fmt.Errorf("decode host envelope %s: %w", method, err)
	}
	if !env.OK {
		if env.Error != nil {
			return nil, env.Error
		}
		return nil, fmt.Errorf("host callback %s failed", method)
	}
	if rc != 0 {
		return nil, fmt.Errorf("host callback %s returned code=%d", method, int(rc))
	}
	return append(json.RawMessage(nil), env.Result...), nil
}

//export cliproxy_plugin_init
func cliproxy_plugin_init(host *C.cliproxy_host_api, p *C.cliproxy_plugin_api) C.int {
	if p == nil {
		return 1
	}
	C.store_host_api(host)
	p.abi_version = 1
	p.call = C.call_fn(C.cliproxyPluginCall)
	p.free_buffer = C.free_fn(C.cliproxyPluginFree)
	p.shutdown = C.shutdown_fn(C.cliproxyPluginShutdown)
	return 0
}

//export cliproxyPluginCall
func cliproxyPluginCall(method *C.char, req *C.uint8_t, n C.size_t, out *C.cliproxy_buffer) C.int {
	if method == nil || out == nil {
		return 1
	}
	out.ptr = nil
	out.len = 0
	var raw []byte
	if req != nil && n > 0 {
		raw = C.GoBytes(unsafe.Pointer(req), C.int(n))
	}
	b, err := executePluginCall(C.GoString(method), raw)
	if err != nil {
		return 1
	}
	out.ptr = C.CBytes(b)
	out.len = C.size_t(len(b))
	return 0
}

//export cliproxyPluginFree
func cliproxyPluginFree(ptr unsafe.Pointer, _ C.size_t) {
	if ptr != nil {
		C.free(ptr)
	}
}

//export cliproxyPluginShutdown
func cliproxyPluginShutdown() {
	defer func() {
		if recovered := recover(); recovered != nil {
			log.Printf("keyring: shutdown panic recovered: %v", recovered)
		}
	}()
	lifecycle.quiesce(2 * time.Second)
}

func main() {}

func executePluginCall(method string, raw []byte) (encoded []byte, marshalErr error) {
	var result any
	var err error
	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				log.Printf("keyring: panic recovered in %s: %v", method, recovered)
				err = newPluginError("keyring_panic", fmt.Sprintf("keyring internal panic in %s", method), http.StatusInternalServerError)
			}
		}()
		result, err = dispatch(method, raw)
	}()

	var envelope any
	if err != nil {
		pe := toPluginError(err)
		if pe.HTTPStatus == 0 || pe.HTTPStatus >= 500 {
			log.Printf("keyring: %s: %s", method, pe.Message)
		}
		envelope = map[string]any{"ok": false, "error": pe}
	} else {
		envelope = map[string]any{"ok": true, "result": result}
	}
	return json.Marshal(envelope)
}

func registrationPayload(schemaVersion uint32) map[string]any {
	return map[string]any{
		"schema_version": schemaVersion,
		"metadata": map[string]any{
			"Name":             "keyring",
			"Version":          version,
			"Author":           "iiimabbie",
			"GitHubRepository": "https://github.com/iiimabbie/cpa-keyring",
			"ConfigFields": []any{
				map[string]any{"Name": "alias_prefix", "Type": "string", "Default": defaultAliasPrefix, "Description": "Required lowercase namespace prefix for protected aliases (cannot be empty or acp/)"},
				map[string]any{"Name": "upstream", "Type": "object", "Description": "Single OpenAI-compatible API-key upstream and executor-owned account pool"},
				map[string]any{"Name": "aliases", "Type": "array", "Description": "Protected model aliases mapped to upstream models (kept out of CPA shared registry)"},
				map[string]any{"Name": "keys", "Type": "array", "Description": "Per caller_scope account and alias bindings"},
			},
		},
		"capabilities": map[string]any{
			"model_router":            true,
			"executor":                true,
			"executor_model_scope":    "static",
			"executor_input_formats":  []string{"chat-completions"},
			"executor_output_formats": []string{"chat-completions"},
			"response_interceptor":    true,
			"management_api":          true,
		},
	}
}

func dispatch(method string, raw []byte) (any, error) {
	switch method {
	case "plugin.register", "plugin.reconfigure":
		lifecycle.reset()
		schemaVersion, err := configure(raw)
		if err != nil {
			return nil, newPluginError("invalid_config", err.Error(), http.StatusBadRequest)
		}
		return registrationPayload(schemaVersion), nil
	case "plugin.quiesce":
		lifecycle.quiesce(2 * time.Second)
		return map[string]any{}, nil
	case "plugin.shutdown":
		lifecycle.quiesce(2 * time.Second)
		return map[string]any{}, nil
	case "executor.identifier":
		return map[string]any{"identifier": pluginIdentifier}, nil
	case "model.route":
		return handleModelRoute(loadedConfig(), raw)
	case "executor.execute":
		return handleExecutorExecute(loadedConfig(), getHostBridge(), raw)
	case "executor.execute_stream":
		return handleExecutorExecuteStream(loadedConfig(), getHostBridge(), raw)
	case "executor.count_tokens":
		return handleExecutorCountTokens(loadedConfig(), raw)
	case "executor.http_request":
		return nil, newPluginError("not_implemented", "keyring: executor.http_request is not supported", http.StatusNotImplemented)
	case "response.intercept_after":
		return handleResponseInterceptAfter(loadedConfig(), raw)
	case "management.register":
		return map[string]any{
			"resources": []any{
				map[string]any{
					"Path":        "/open",
					"Menu":        "Keyring",
					"Description": "Manage Keyring executor credential pool and caller bindings",
				},
			},
		}, nil
	case "management.handle":
		return map[string]any{
			"StatusCode": http.StatusOK,
			"Headers": http.Header{
				"Content-Type":            []string{"text/html; charset=utf-8"},
				"Cache-Control":           []string{"no-store"},
				"X-Content-Type-Options":  []string{"nosniff"},
				"Referrer-Policy":         []string{"no-referrer"},
				"Content-Security-Policy": []string{resourceCSP},
			},
			"Body": []byte(page),
		}, nil
	default:
		return nil, newPluginError("unknown_method", fmt.Sprintf("unsupported method %s", method), http.StatusNotImplemented)
	}
}
