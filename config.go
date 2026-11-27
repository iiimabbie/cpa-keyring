package main

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"
)

const (
	defaultAliasPrefix    = "keyring/"
	defaultTimeoutSeconds = 120
	maxTimeoutSeconds     = 600
	minMaskRevealRunes    = 16
	reservedHomePrefix    = "acp/"
	minSchemaVersion      = 6
	maxSchemaVersion      = 6
)

var (
	accountIDPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	envVarNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

type pluginConfig struct {
	Enabled     bool           `yaml:"enabled" json:"enabled"`
	Priority    int            `yaml:"priority" json:"priority"`
	Store       any            `yaml:"store,omitempty" json:"store,omitempty"`
	AliasPrefix *string        `yaml:"alias_prefix,omitempty" json:"alias_prefix,omitempty"`
	Upstream    upstreamConfig `yaml:"upstream,omitempty" json:"upstream,omitzero"`
	Aliases     []aliasConfig  `yaml:"aliases,omitempty" json:"aliases,omitempty"`
	Keys        []keyRule      `yaml:"keys,omitempty" json:"keys,omitempty"`
}

type upstreamConfig struct {
	BaseURL        string          `yaml:"base_url,omitempty" json:"base_url,omitempty"`
	TimeoutSeconds int             `yaml:"timeout_seconds,omitempty" json:"timeout_seconds,omitzero"`
	Accounts       []accountConfig `yaml:"accounts,omitempty" json:"accounts,omitempty"`
}

type accountConfig struct {
	ID        string            `yaml:"id" json:"id"`
	Name      string            `yaml:"name,omitempty" json:"name,omitempty"`
	APIKey    string            `yaml:"api_key,omitempty" json:"api_key,omitempty"`
	APIKeyEnv string            `yaml:"api_key_env,omitempty" json:"api_key_env,omitempty"`
	Priority  int               `yaml:"priority,omitempty" json:"priority,omitzero"`
	Enabled   *bool             `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Headers   map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
}

type aliasConfig struct {
	ID            string `yaml:"id" json:"id"`
	UpstreamModel string `yaml:"upstream_model" json:"upstream_model"`
	OwnedBy       string `yaml:"owned_by,omitempty" json:"owned_by,omitempty"`
}

type keyRule struct {
	Scope    string   `yaml:"scope" json:"scope"`
	Name     string   `yaml:"name,omitempty" json:"name,omitempty"`
	Note     string   `yaml:"note,omitempty" json:"note,omitempty"`
	Accounts []string `yaml:"accounts,omitempty" json:"accounts,omitempty"`
	Aliases  []string `yaml:"aliases,omitempty" json:"aliases,omitempty"`
}

type compiledAccount struct {
	ID        string
	Name      string
	APIKey    string
	APIKeyEnv string
	Priority  int
	Enabled   bool
	Headers   map[string]string
}

func (a compiledAccount) resolveAPIKey(lookupEnv func(string) (string, bool)) (string, bool) {
	if !a.Enabled {
		return "", false
	}
	if a.APIKeyEnv != "" {
		if lookupEnv == nil {
			lookupEnv = lookupProcessEnv
		}
		v, ok := lookupEnv(a.APIKeyEnv)
		v = strings.TrimSpace(v)
		if !ok || v == "" {
			return "", false
		}
		return v, true
	}
	if a.APIKey == "" {
		return "", false
	}
	return a.APIKey, true
}

type compiledAlias struct {
	ID            string
	UpstreamModel string
	OwnedBy       string
}

type compiledRule struct {
	Scope         string
	Name          string
	Note          string
	AccountIDs    []string
	aliasExact    map[string]struct{}
	aliasPatterns []*regexp.Regexp
}

func (r compiledRule) allowsAlias(canonicalAliasID string) bool {
	if _, ok := r.aliasExact[canonicalAliasID]; ok {
		return true
	}
	for _, p := range r.aliasPatterns {
		if p.MatchString(canonicalAliasID) {
			return true
		}
	}
	return false
}

type compiledConfig struct {
	enabled            bool
	aliasPrefix        string
	baseURL            string
	chatCompletionsURL string
	timeout            time.Duration
	accounts           []compiledAccount
	accountsByID       map[string]compiledAccount
	aliases            []compiledAlias
	aliasesByID        map[string]compiledAlias
	rulesByScope       map[string]compiledRule
	lookupEnv          func(string) (string, bool)
}

var currentConfig atomic.Pointer[compiledConfig]

func init() {
	currentConfig.Store(&compiledConfig{
		aliasPrefix:  defaultAliasPrefix,
		timeout:      defaultTimeoutSeconds * time.Second,
		accountsByID: map[string]compiledAccount{},
		aliasesByID:  map[string]compiledAlias{},
		rulesByScope: map[string]compiledRule{},
		lookupEnv:    lookupProcessEnv,
	})
}

func loadedConfig() *compiledConfig {
	cfg := currentConfig.Load()
	if cfg != nil {
		return cfg
	}
	return &compiledConfig{
		aliasPrefix:  defaultAliasPrefix,
		timeout:      defaultTimeoutSeconds * time.Second,
		accountsByID: map[string]compiledAccount{},
		aliasesByID:  map[string]compiledAlias{},
		rulesByScope: map[string]compiledRule{},
		lookupEnv:    lookupProcessEnv,
	}
}

func scopeOf(key string) string {
	h := sha256.Sum256([]byte("cli-proxy-api:caller-scope:v1\x00" + key))
	return hex.EncodeToString(h[:])
}

func maskSecret(s string) string {
	runes := []rune(strings.TrimSpace(s))
	if len(runes) < minMaskRevealRunes {
		return "••••"
	}
	return string(runes[:4]) + "…" + string(runes[len(runes)-4:])
}

func normalizeModelName(raw string) (canonical string, hasThinkingSuffix bool) {
	trimmed := strings.TrimSpace(raw)
	canonical = strings.ToLower(trimmed)
	hasThinkingSuffix = strings.ContainsAny(trimmed, "()")
	return canonical, hasThinkingSuffix
}

func (c *compiledConfig) matchesProtectedPrefix(rawModel string) bool {
	if c == nil || c.aliasPrefix == "" {
		return false
	}
	canonical, _ := normalizeModelName(rawModel)
	return strings.HasPrefix(canonical, c.aliasPrefix)
}

func (c *compiledConfig) policy(scope string) (compiledRule, bool) {
	if c == nil {
		return compiledRule{}, false
	}
	s := strings.ToLower(strings.TrimSpace(scope))
	if s == "" {
		return compiledRule{}, false
	}
	r, ok := c.rulesByScope[s]
	return r, ok
}

func (c *compiledConfig) authorizedAccountsFor(r compiledRule) []compiledAccount {
	if c == nil || len(r.AccountIDs) == 0 {
		return nil
	}
	out := make([]compiledAccount, 0, len(r.AccountIDs))
	for _, id := range r.AccountIDs {
		acct, ok := c.accountsByID[id]
		if !ok {
			continue
		}
		if _, okKey := acct.resolveAPIKey(c.lookupEnv); !okKey {
			continue
		}
		out = append(out, acct)
	}
	slices.SortStableFunc(out, func(a, b compiledAccount) int {
		if c := cmp.Compare(b.Priority, a.Priority); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return out
}

func (c *compiledConfig) authorizedAliasesFor(r compiledRule) []compiledAlias {
	if c == nil || len(c.aliases) == 0 {
		return nil
	}
	out := make([]compiledAlias, 0, len(c.aliases))
	for _, alias := range c.aliases {
		if r.allowsAlias(alias.ID) {
			out = append(out, alias)
		}
	}
	return out
}

func configure(raw []byte) (uint32, error) {
	var req struct {
		ConfigYAML    []byte `json:"config_yaml"`
		SchemaVersion uint32 `json:"schema_version"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return 0, fmt.Errorf("keyring lifecycle request: %w", err)
	}
	if req.SchemaVersion < minSchemaVersion {
		return 0, fmt.Errorf("keyring requires plugin schema version %d or newer (host reported %d)", minSchemaVersion, req.SchemaVersion)
	}
	negotiated := min(uint32(maxSchemaVersion), req.SchemaVersion)

	var cfg pluginConfig
	if len(bytes.TrimSpace(req.ConfigYAML)) > 0 {
		dec := yaml.NewDecoder(bytes.NewReader(req.ConfigYAML))
		dec.KnownFields(true)
		if err := dec.Decode(&cfg); err != nil {
			return 0, fmt.Errorf("keyring configuration: %w", err)
		}
	}

	compiled, err := compileConfig(cfg, lookupProcessEnv)
	if err != nil {
		return 0, err
	}
	currentConfig.Store(compiled)
	return negotiated, nil
}

func compileConfig(cfg pluginConfig, lookupEnv func(string) (string, bool)) (*compiledConfig, error) {
	if lookupEnv == nil {
		lookupEnv = lookupProcessEnv
	}

	prefix, err := validateAliasPrefix(cfg.AliasPrefix)
	if err != nil {
		return nil, err
	}

	timeoutSeconds := cmp.Or(cfg.Upstream.TimeoutSeconds, defaultTimeoutSeconds)
	if timeoutSeconds < 1 || timeoutSeconds > maxTimeoutSeconds {
		return nil, fmt.Errorf("upstream.timeout_seconds must be between 1 and %d", maxTimeoutSeconds)
	}

	rawBaseURL := strings.TrimSpace(cfg.Upstream.BaseURL)
	hasPoolEntities := len(cfg.Upstream.Accounts) > 0 || len(cfg.Aliases) > 0
	var normalizedBaseURL, chatURL string
	if rawBaseURL != "" || hasPoolEntities {
		normalizedBaseURL, err = validateBaseURL(rawBaseURL)
		if err != nil {
			return nil, err
		}
		chatURL = normalizedBaseURL + "/chat/completions"
	}

	accounts := make([]compiledAccount, 0, len(cfg.Upstream.Accounts))
	accountsByID := make(map[string]compiledAccount, len(cfg.Upstream.Accounts))
	seenAccountFold := make(map[string]struct{}, len(cfg.Upstream.Accounts))
	for _, rawAcct := range cfg.Upstream.Accounts {
		acct, err := compileAccount(rawAcct)
		if err != nil {
			return nil, err
		}
		fold := strings.ToLower(acct.ID)
		if _, dup := seenAccountFold[fold]; dup {
			return nil, fmt.Errorf("duplicate upstream account id %q", acct.ID)
		}
		seenAccountFold[fold] = struct{}{}
		accounts = append(accounts, acct)
		accountsByID[acct.ID] = acct
	}

	aliases := make([]compiledAlias, 0, len(cfg.Aliases))
	aliasesByID := make(map[string]compiledAlias, len(cfg.Aliases))
	for _, rawAlias := range cfg.Aliases {
		alias, err := compileAlias(rawAlias, prefix)
		if err != nil {
			return nil, err
		}
		if _, dup := aliasesByID[alias.ID]; dup {
			return nil, fmt.Errorf("duplicate alias id %q", alias.ID)
		}
		aliases = append(aliases, alias)
		aliasesByID[alias.ID] = alias
	}

	rulesByScope := make(map[string]compiledRule, len(cfg.Keys))
	for _, rawRule := range cfg.Keys {
		r, err := compileKeyRule(rawRule, prefix, accountsByID, aliasesByID)
		if err != nil {
			return nil, err
		}
		if _, dup := rulesByScope[r.Scope]; dup {
			return nil, fmt.Errorf("duplicate caller scope %q", r.Scope)
		}
		rulesByScope[r.Scope] = r
	}

	return &compiledConfig{
		enabled:            cfg.Enabled,
		aliasPrefix:        prefix,
		baseURL:            normalizedBaseURL,
		chatCompletionsURL: chatURL,
		timeout:            time.Duration(timeoutSeconds) * time.Second,
		accounts:           accounts,
		accountsByID:       accountsByID,
		aliases:            aliases,
		aliasesByID:        aliasesByID,
		rulesByScope:       rulesByScope,
		lookupEnv:          lookupEnv,
	}, nil
}

func validateAliasPrefix(raw *string) (string, error) {
	if raw == nil {
		return defaultAliasPrefix, nil
	}
	trimmed := strings.TrimSpace(*raw)
	if trimmed == "" {
		return "", fmt.Errorf("alias_prefix must not be empty")
	}
	if hasForbiddenIdentifierChars(trimmed) || strings.ContainsAny(trimmed, "()*?") {
		return "", fmt.Errorf("invalid alias_prefix %q", trimmed)
	}
	prefix := strings.ToLower(trimmed)
	if strings.HasPrefix(prefix, reservedHomePrefix) || strings.HasPrefix(reservedHomePrefix, prefix) {
		return "", fmt.Errorf("alias_prefix %q conflicts with reserved Home prefix %q", prefix, reservedHomePrefix)
	}
	return prefix, nil
}

func validateBaseURL(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("upstream.base_url is required when accounts or aliases are configured")
	}
	if hasControlOrSpace(raw) {
		return "", fmt.Errorf("upstream.base_url contains invalid whitespace or control characters")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid upstream.base_url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("upstream.base_url must use http or https scheme")
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("upstream.base_url must include a valid host")
	}
	if u.User != nil {
		return "", fmt.Errorf("upstream.base_url must not contain userinfo credentials")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("upstream.base_url must not contain query parameters or fragments")
	}
	u.Scheme = scheme
	normalized := strings.TrimRight(u.String(), "/")
	return normalized, nil
}

func compileAccount(raw accountConfig) (compiledAccount, error) {
	id := strings.TrimSpace(raw.ID)
	if !accountIDPattern.MatchString(id) {
		return compiledAccount{}, fmt.Errorf("invalid upstream account id %q", raw.ID)
	}
	apiKey := strings.TrimSpace(raw.APIKey)
	apiKeyEnv := strings.TrimSpace(raw.APIKeyEnv)
	if apiKey != "" && apiKeyEnv != "" {
		return compiledAccount{}, fmt.Errorf("account %q must set either api_key or api_key_env, not both", id)
	}
	if apiKey == "" && apiKeyEnv == "" {
		return compiledAccount{}, fmt.Errorf("account %q must set api_key_env or api_key", id)
	}
	if apiKeyEnv != "" && !envVarNamePattern.MatchString(apiKeyEnv) {
		return compiledAccount{}, fmt.Errorf("account %q has invalid api_key_env %q", id, raw.APIKeyEnv)
	}
	if apiKey != "" && hasControlChars(apiKey) {
		return compiledAccount{}, fmt.Errorf("account %q api_key contains control characters", id)
	}

	enabled := true
	if raw.Enabled != nil {
		enabled = *raw.Enabled
	}

	var headers map[string]string
	if len(raw.Headers) > 0 {
		headers = make(map[string]string, len(raw.Headers))
		for k, v := range raw.Headers {
			name := strings.TrimSpace(k)
			if name == "" || hasControlOrSpace(name) {
				return compiledAccount{}, fmt.Errorf("account %q has invalid header name %q", id, k)
			}
			if isRestrictedUpstreamHeader(name) {
				return compiledAccount{}, fmt.Errorf("account %q header %q is not allowed", id, name)
			}
			if hasControlChars(v) {
				return compiledAccount{}, fmt.Errorf("account %q header %q contains control characters", id, name)
			}
			headers[name] = v
		}
	}

	return compiledAccount{
		ID:        id,
		Name:      cmp.Or(strings.TrimSpace(raw.Name), id),
		APIKey:    apiKey,
		APIKeyEnv: apiKeyEnv,
		Priority:  raw.Priority,
		Enabled:   enabled,
		Headers:   headers,
	}, nil
}

func isRestrictedUpstreamHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "authorization", "proxy-authorization", "host", "content-length", "transfer-encoding", "connection", "content-type", "cookie", "cookie2":
		return true
	default:
		return false
	}
}

func compileAlias(raw aliasConfig, prefix string) (compiledAlias, error) {
	trimmedID := strings.TrimSpace(raw.ID)
	if trimmedID == "" || hasForbiddenIdentifierChars(trimmedID) || strings.ContainsAny(trimmedID, "()*?") {
		return compiledAlias{}, fmt.Errorf("invalid alias id %q", raw.ID)
	}
	id := strings.ToLower(trimmedID)
	rest, ok := strings.CutPrefix(id, prefix)
	if !ok || rest == "" {
		return compiledAlias{}, fmt.Errorf("alias %q must start with alias_prefix %q", raw.ID, prefix)
	}
	upstreamModel := strings.TrimSpace(raw.UpstreamModel)
	if upstreamModel == "" || hasControlOrSpace(upstreamModel) {
		return compiledAlias{}, fmt.Errorf("alias %q has invalid upstream_model %q", id, raw.UpstreamModel)
	}
	return compiledAlias{
		ID:            id,
		UpstreamModel: upstreamModel,
		OwnedBy:       cmp.Or(strings.TrimSpace(raw.OwnedBy), "keyring"),
	}, nil
}

func compileKeyRule(raw keyRule, prefix string, accountsByID map[string]compiledAccount, aliasesByID map[string]compiledAlias) (compiledRule, error) {
	b, err := hex.DecodeString(raw.Scope)
	if err != nil || len(b) != 32 || raw.Scope != strings.ToLower(raw.Scope) {
		return compiledRule{}, fmt.Errorf("invalid caller scope %q", raw.Scope)
	}

	accountIDs := make([]string, 0, len(raw.Accounts))
	seenAccounts := make(map[string]struct{}, len(raw.Accounts))
	for _, rawID := range raw.Accounts {
		id := strings.TrimSpace(rawID)
		if _, ok := accountsByID[id]; !ok {
			return compiledRule{}, fmt.Errorf("key rule %q references unknown account %q", raw.Scope, rawID)
		}
		if _, dup := seenAccounts[id]; dup {
			continue
		}
		seenAccounts[id] = struct{}{}
		accountIDs = append(accountIDs, id)
	}

	aliasExact := make(map[string]struct{})
	aliasPatterns := make([]*regexp.Regexp, 0)
	for _, rawPattern := range raw.Aliases {
		trimmed := strings.TrimSpace(rawPattern)
		if trimmed == "" || hasForbiddenIdentifierChars(trimmed) || strings.ContainsAny(trimmed, "()") {
			return compiledRule{}, fmt.Errorf("key rule %q has invalid alias entry %q", raw.Scope, rawPattern)
		}
		pat := strings.ToLower(trimmed)
		if strings.ContainsAny(pat, "*?") {
			re, err := compileGlob(pat)
			if err != nil {
				return compiledRule{}, fmt.Errorf("key rule %q: %w", raw.Scope, err)
			}
			aliasPatterns = append(aliasPatterns, re)
			continue
		}
		if !strings.HasPrefix(pat, prefix) {
			return compiledRule{}, fmt.Errorf("key rule %q alias %q must start with alias_prefix %q", raw.Scope, rawPattern, prefix)
		}
		if _, ok := aliasesByID[pat]; !ok {
			return compiledRule{}, fmt.Errorf("key rule %q references unknown alias %q", raw.Scope, rawPattern)
		}
		aliasExact[pat] = struct{}{}
	}

	return compiledRule{
		Scope:         raw.Scope,
		Name:          strings.TrimSpace(raw.Name),
		Note:          strings.TrimSpace(raw.Note),
		AccountIDs:    accountIDs,
		aliasExact:    aliasExact,
		aliasPatterns: aliasPatterns,
	}, nil
}

func compileGlob(pattern string) (*regexp.Regexp, error) {
	q := regexp.QuoteMeta(pattern)
	q = strings.ReplaceAll(q, `\*`, ".*")
	q = strings.ReplaceAll(q, `\?`, ".")
	re, err := regexp.Compile("^(?:" + q + ")$")
	if err != nil {
		return nil, fmt.Errorf("invalid glob %q: %w", pattern, err)
	}
	return re, nil
}

func hasControlChars(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func hasControlOrSpace(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

func hasForbiddenIdentifierChars(s string) bool {
	return hasControlOrSpace(s)
}
