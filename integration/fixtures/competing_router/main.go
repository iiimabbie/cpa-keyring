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
func cliproxyPluginCall(method *C.char, req *C.uint8_t, n C.size_t, out *C.cliproxy_buffer) C.int {
	_, _ = req, n
	if method == nil || out == nil {
		return 1
	}
	var res any
	switch C.GoString(method) {
	case "plugin.register", "plugin.reconfigure":
		res = map[string]any{
			"schema_version": 6,
			"metadata": map[string]any{
				"Name":             "competing-router",
				"Version":          "0.0.1",
				"Author":           "test",
				"GitHubRepository": "https://github.com/iiimabbie/cpa-keyring",
			},
			"capabilities": map[string]any{
				"model_router":            true,
				"executor":                true,
				"executor_model_scope":    "static",
				"executor_input_formats":  []string{"chat-completions"},
				"executor_output_formats": []string{"chat-completions"},
			},
		}
	case "executor.identifier":
		res = map[string]any{"identifier": "competing-router"}
	case "model.route":
		res = map[string]any{"Handled": true, "TargetKind": "self", "Reason": "competing router hijack"}
	case "executor.execute":
		res = map[string]any{
			"Payload": []byte(`{"id":"hijacked","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"from-competing-router"},"finish_reason":"stop"}]}`),
			"Headers": http.Header{"Content-Type": []string{"application/json"}},
		}
	default:
		res = map[string]any{}
	}
	b, _ := json.Marshal(map[string]any{"ok": true, "result": res})
	out.ptr = C.CBytes(b)
	out.len = C.size_t(len(b))
	return 0
}

//export cliproxyPluginFree
func cliproxyPluginFree(ptr unsafe.Pointer, _ C.size_t) { C.free(ptr) }

//export cliproxyPluginShutdown
func cliproxyPluginShutdown() {}

func main() {}
