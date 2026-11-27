package main

import (
	"encoding/json"
	"strings"
)

type responseInterceptRequest struct {
	Kind           string         `json:"Kind"`
	SourceFormat   string         `json:"SourceFormat"`
	Model          string         `json:"Model"`
	RequestedModel string         `json:"RequestedModel"`
	Metadata       map[string]any `json:"Metadata"`
	Body           []byte         `json:"Body"`
}

func handleResponseInterceptAfter(cfg *compiledConfig, raw []byte) (any, error) {
	var req responseInterceptRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	if req.Kind != "" && req.Kind != "model_list" {
		return map[string]any{}, nil
	}
	if req.Kind == "" && (req.Model != "" || req.RequestedModel != "") {
		return map[string]any{}, nil
	}

	// Only trust host-authenticated caller_scope from Metadata; never inspect RequestHeaders.
	scope, _ := req.Metadata["caller_scope"].(string)
	rule, ok := cfg.policy(scope)
	if !ok {
		return map[string]any{}, nil
	}
	if len(cfg.authorizedAccountsFor(rule)) == 0 {
		return map[string]any{}, nil
	}
	aliases := cfg.authorizedAliasesFor(rule)
	if len(aliases) == 0 {
		return map[string]any{}, nil
	}

	out, changed, err := injectAuthorizedAliases(req.Body, req.SourceFormat, aliases)
	if err != nil {
		return nil, err
	}
	if !changed {
		return map[string]any{}, nil
	}
	return map[string]any{"Body": out}, nil
}

func injectAuthorizedAliases(body []byte, sourceFormat string, aliases []compiledAlias) ([]byte, bool, error) {
	if len(body) == 0 || len(aliases) == 0 {
		return nil, false, nil
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(body, &obj) != nil || obj == nil {
		return nil, false, nil
	}

	var objectType string
	_ = json.Unmarshal(obj["object"], &objectType)

	_, hasMore := obj["has_more"]
	isOpenAIList := objectType == "list" && obj["data"] != nil
	isClaudeList := !isOpenAIList && obj["data"] != nil && hasMore &&
		(obj["first_id"] != nil || obj["last_id"] != nil || strings.EqualFold(strings.TrimSpace(sourceFormat), "claude"))

	if !isOpenAIList && !isClaudeList {
		return nil, false, nil
	}

	var entries []json.RawMessage
	if err := json.Unmarshal(obj["data"], &entries); err != nil {
		return nil, false, nil
	}

	existing := make(map[string]struct{}, len(entries))
	ids := make([]string, 0, len(entries)+len(aliases))
	for _, entry := range entries {
		var item struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(entry, &item) != nil {
			return nil, false, nil
		}
		if id := strings.TrimSpace(item.ID); id != "" {
			existing[strings.ToLower(id)] = struct{}{}
			ids = append(ids, id)
		}
	}

	added := false
	for _, alias := range aliases {
		if _, dup := existing[alias.ID]; dup {
			continue
		}
		var item any
		if isClaudeList {
			item = map[string]any{
				"id":           alias.ID,
				"type":         "model",
				"display_name": alias.ID,
				"created_at":   "1970-01-01T00:00:00Z",
			}
		} else {
			item = map[string]any{
				"id":       alias.ID,
				"object":   "model",
				"created":  0,
				"owned_by": alias.OwnedBy,
			}
		}
		rawEntry, err := json.Marshal(item)
		if err != nil {
			return nil, false, err
		}
		entries = append(entries, rawEntry)
		existing[alias.ID] = struct{}{}
		ids = append(ids, alias.ID)
		added = true
	}

	if !added {
		return nil, false, nil
	}

	dataBytes, err := json.Marshal(entries)
	if err != nil {
		return nil, false, err
	}
	obj["data"] = dataBytes

	if isClaudeList {
		first, last := "", ""
		if len(ids) > 0 {
			first = ids[0]
			last = ids[len(ids)-1]
		}
		obj["first_id"], err = json.Marshal(first)
		if err != nil {
			return nil, false, err
		}
		obj["last_id"], err = json.Marshal(last)
		if err != nil {
			return nil, false, err
		}
	}

	out, err := json.Marshal(obj)
	if err != nil {
		return nil, false, err
	}
	return out, true, nil
}
