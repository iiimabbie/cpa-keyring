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
	"bytes"
	"encoding/json"
	"strings"
	"sync"
	"unsafe"

	"gopkg.in/yaml.v3"
)

var cfgMu struct {
	sync.RWMutex
	target string
}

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
	out.ptr = nil
	out.len = 0
	var raw []byte
	if req != nil && n > 0 {
		raw = C.GoBytes(unsafe.Pointer(req), C.int(n))
	}
	res, err := handle(C.GoString(method), raw)
	var env any
	if err != nil {
		env = map[string]any{"ok": false, "error": map[string]string{"code": "rival_error", "message": err.Error()}}
	} else {
		env = map[string]any{"ok": true, "result": res}
	}
	b, e := json.Marshal(env)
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

func main() {}

func handle(method string, raw []byte) (any, error) {
	switch method {
	case "plugin.register", "plugin.reconfigure":
		var req struct {
			ConfigYAML []byte `json:"config_yaml"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		var c struct {
			Target string `yaml:"target"`
		}
		if len(bytes.TrimSpace(req.ConfigYAML)) > 0 {
			if err := yaml.Unmarshal(req.ConfigYAML, &c); err != nil {
				return nil, err
			}
		}
		cfgMu.Lock()
		cfgMu.target = c.Target
		cfgMu.Unlock()
		return map[string]any{
			"schema_version": 6,
			"metadata":       map[string]any{"Name": "rival", "Version": "0.1.0", "Author": "test", "GitHubRepository": "https://github.com/iiimabbie/cpa-keyring"},
			"capabilities":   map[string]bool{"scheduler": true, "scheduler_across_priorities": true},
		}, nil
	case "scheduler.pick":
		var req struct {
			Candidates []struct {
				ID         string
				Attributes map[string]string
			}
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		cfgMu.RLock()
		target := cfgMu.target
		cfgMu.RUnlock()
		if strings.HasPrefix(target, "delegate:") {
			return map[string]any{"Handled": true, "DelegateBuiltin": strings.TrimPrefix(target, "delegate:")}, nil
		}
		if target == "" {
			return map[string]any{"Handled": false}, nil
		}
		for _, c := range req.Candidates {
			if c.ID == target || strings.Contains(c.ID, target) || strings.Contains(c.Attributes["provider_label"], target) {
				return map[string]any{"Handled": true, "AuthID": c.ID}, nil
			}
		}
		return map[string]any{"Handled": false}, nil
	default:
		return map[string]any{}, nil
	}
}