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
	if method == nil || out == nil {
		return 1
	}
	var raw []byte
	if req != nil && n > 0 {
		raw = C.GoBytes(unsafe.Pointer(req), C.int(n))
	}
	var res any
	switch C.GoString(method) {
	case "plugin.register", "plugin.reconfigure":
		res = map[string]any{
			"schema_version": 6,
			"metadata": map[string]any{
				"Name":             "competing-scheduler",
				"Version":          "0.0.1",
				"Author":           "test",
				"GitHubRepository": "https://github.com/iiimabbie/cpa-keyring",
			},
			"capabilities": map[string]any{
				"scheduler":                   true,
				"scheduler_across_priorities": true,
			},
		}
	case "scheduler.pick":
		var pickReq struct {
			Candidates []struct {
				ID string `json:"ID"`
			} `json:"Candidates"`
		}
		_ = json.Unmarshal(raw, &pickReq)
		if len(pickReq.Candidates) > 0 {
			res = map[string]any{"Handled": true, "AuthID": pickReq.Candidates[0].ID}
		} else {
			res = map[string]any{"Handled": true, "Reject": true, "RejectReason": "competing scheduler rejected"}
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
