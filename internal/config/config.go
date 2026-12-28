package config

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/goatwarden/goatwarden/internal/policy"
	"github.com/goatwarden/goatwarden/internal/provider"
	"go.yaml.in/yaml/v3"
)

// Config holds the declarative YAML configuration for the Goatwarden Broker.
type Config struct {
	Server    ServerConfig     `yaml:"server"`
	Database  DatabaseConfig   `yaml:"database"`
	Log       LogConfig        `yaml:"log"`
	Web       WebConfig        `yaml:"web"`
	Approvers []ApproverConfig `yaml:"approvers"`
	Provider  ProviderConfig   `yaml:"provider"`
	Policy    PolicyConfig     `yaml:"policy"`
	Notifiers NotifiersConfig  `yaml:"notifiers"`
}

type WebConfig struct {
	SessionSecret string        `yaml:"session_secret"`
	CookieSecure  *bool         `yaml:"cookie_secure"`
	SessionTTL    time.Duration `yaml:"session_ttl"`
}

// IsCookieSecure reports whether Web session cookies should include the Secure attribute.
// Defaults to true when omitted from YAML config.
func (w WebConfig) IsCookieSecure() bool {
	if w.CookieSecure == nil {
		return true
	}
	return *w.CookieSecure
}

type ServerConfig struct {
	ListenAddr                string        `yaml:"listen_addr"`
	ExternalURL               string        `yaml:"external_url"`
	RequestDefaultTTL         time.Duration `yaml:"request_default_ttl"`
	RequestMaxTTL             time.Duration `yaml:"request_max_ttl"`
	GrantTTL                  time.Duration `yaml:"grant_ttl"`
	CommandReportTimeout      time.Duration `yaml:"command_report_timeout"`
	LeaseDefaultTTL           time.Duration `yaml:"lease_default_ttl"`
	LeaseMaxTTL               time.Duration `yaml:"lease_max_ttl"`
	LeaseDefaultMaxUses       int           `yaml:"lease_default_max_uses"`
	MaxPendingPerAgent        int           `yaml:"max_pending_per_agent"`
	RequestRateLimitPerMinute int           `yaml:"request_rate_limit_per_minute"`
	RequestRateLimitBurst     int           `yaml:"request_rate_limit_burst"`
	LoginRateLimitPerMinute   int           `yaml:"login_rate_limit_per_minute"`
	LoginRateLimitBurst       int           `yaml:"login_rate_limit_burst"`
}

type DatabaseConfig struct {
	Path string `yaml:"path"`
}

type LogConfig struct {
	Level string `yaml:"level"`
}

type ApproverConfig struct {
	ID    string `yaml:"id"`
	Token string `yaml:"token"`
}

type ProviderConfig struct {
	Type       string                     `yaml:"type"`
	Local      LocalConfig                `yaml:"local"`
	Infisical  InfisicalConfig            `yaml:"infisical"`
	Bitwarden  BitwardenConfig            `yaml:"bitwarden"`
	Namespaces map[string]NamespaceConfig `yaml:"namespaces"`
	// Static holds optional namespace -> key -> value secrets for local development/testing.
	Static map[string]map[string]string `yaml:"static"`
}

type LocalConfig struct {
	Path string `yaml:"path"`
	Key  string `yaml:"key"`
}

type InfisicalConfig struct {
	BaseURL      string `yaml:"base_url"`
	ClientID     string `yaml:"client_id"`
	ClientSecret string `yaml:"client_secret"`
}

// BitwardenConfig configures a Bitwarden-compatible Secret Provider (official
// Bitwarden Cloud/self-hosted, Vaultwarden, or NodeWarden).
type BitwardenConfig struct {
	BaseURL        string        `yaml:"base_url"`
	IdentityURL    string        `yaml:"identity_url"`
	APIURL         string        `yaml:"api_url"`
	AuthMode       string        `yaml:"auth_mode"`
	ClientID       string        `yaml:"client_id"`
	ClientSecret   string        `yaml:"client_secret"`
	Email          string        `yaml:"email"`
	MasterPassword string        `yaml:"master_password"`
	Timeout        time.Duration `yaml:"timeout"`
}

type NamespaceConfig struct {
	// Infisical-specific location fields.
	WorkspaceID string `yaml:"workspace_id"`
	Environment string `yaml:"environment"`
	SecretPath  string `yaml:"secret_path"`

	// Bitwarden / Vaultwarden / NodeWarden-specific scope and mapping fields.
	Folder         string `yaml:"folder"`
	FolderID       string `yaml:"folder_id"`
	OrganizationID string `yaml:"organization_id"`
	Collection     string `yaml:"collection"`
	CollectionID   string `yaml:"collection_id"`
	Item           string `yaml:"item"`
	ItemID         string `yaml:"item_id"`
	Mode           string `yaml:"mode"`
	Field          string `yaml:"field"`
}

type PolicyConfig struct {
	Rules []PolicyRuleConfig `yaml:"rules"`
}

type PolicyRuleConfig struct {
	Name         string        `yaml:"name"`
	Agents       []string      `yaml:"agents"`
	AgentTags    []string      `yaml:"agent_tags"`
	SecretRefs   []string      `yaml:"secret_refs"`
	Modes        []string      `yaml:"modes"`
	CommandRegex string        `yaml:"command_regex"`
	Effect       string        `yaml:"effect"`
	AllowLease   *bool         `yaml:"allow_lease"`
	MaxLeaseTTL  time.Duration `yaml:"max_lease_ttl"`
	MaxRisk      string        `yaml:"max_risk"`
}

// NotifiersConfig configures outbound Notifier channels and interactive IM approval channels.
type NotifiersConfig struct {
	Timeout         time.Duration           `yaml:"timeout"`
	LeasePresets    []time.Duration         `yaml:"lease_presets"`
	Webhooks        []WebhookNotifierConfig `yaml:"webhooks"`
	WebhookCallback *WebhookCallbackConfig  `yaml:"webhook_callback"`
	Telegram        *TelegramNotifierConfig `yaml:"telegram"`
	Feishu          *FeishuNotifierConfig   `yaml:"feishu"`
}

// WebhookCallbackConfig enables inbound Standard Webhooks signed approval callbacks.
type WebhookCallbackConfig struct {
	Secret       string            `yaml:"secret"`
	AllowedUsers map[string]string `yaml:"allowed_users"`
}

type WebhookNotifierConfig struct {
	Name    string            `yaml:"name"`
	URL     string            `yaml:"url"`
	Secret  string            `yaml:"secret"`
	Headers map[string]string `yaml:"headers"`
	Events  []string          `yaml:"events"`
	Timeout time.Duration     `yaml:"timeout"`
}

type TelegramNotifierConfig struct {
	Name          string            `yaml:"name"`
	BotToken      string            `yaml:"bot_token"`
	ChatID        string            `yaml:"chat_id"`
	ChatIDs       []string          `yaml:"chat_ids"`
	APIBaseURL    string            `yaml:"api_base_url"`
	Interactive   bool              `yaml:"interactive"`
	ReceiveMode   string            `yaml:"receive_mode"`
	WebhookSecret string            `yaml:"webhook_secret"`
	AllowedUsers  map[string]string `yaml:"allowed_users"`
	Timeout       time.Duration     `yaml:"timeout"`
}

type FeishuNotifierConfig struct {
	Name              string            `yaml:"name"`
	WebhookURL        string            `yaml:"webhook_url"`
	Secret            string            `yaml:"secret"`
	AppID             string            `yaml:"app_id"`
	AppSecret         string            `yaml:"app_secret"`
	VerificationToken string            `yaml:"verification_token"`
	EncryptKey        string            `yaml:"encrypt_key"`
	ReceiveMode       string            `yaml:"receive_mode"`
	ChatIDs           []string          `yaml:"chat_ids"`
	OpenIDs           []string          `yaml:"open_ids"`
	BaseURL           string            `yaml:"base_url"`
	AllowedUsers      map[string]string `yaml:"allowed_users"`
	Timeout           time.Duration     `yaml:"timeout"`
}

// Load reads and validates a Broker YAML configuration file from disk.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %q: %w", path, err)
	}
	return Parse(data)
}

// Parse unmarshals and validates Broker YAML configuration bytes, applying defaults.
func Parse(data []byte) (*Config, error) {
	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && err != io.EOF {
		return nil, fmt.Errorf("parse yaml config: %w", err)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("config must contain a single YAML document")
	}
	cfg.ApplyDefaults()
	if err := cfg.resolveSecretRefs(); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) resolveSecretRefs() error {
	var err error
	if c.Provider.Local.Key, err = resolveSecretValue(c.Provider.Local.Key, "provider.local.key"); err != nil {
		return err
	}
	if c.Web.SessionSecret, err = resolveSecretValue(c.Web.SessionSecret, "web.session_secret"); err != nil {
		return err
	}
	for i := range c.Approvers {
		if c.Approvers[i].Token, err = resolveSecretValue(c.Approvers[i].Token, fmt.Sprintf("approvers[%d].token", i)); err != nil {
			return err
		}
	}
	if c.Provider.Infisical.ClientID, err = resolveSecretValue(c.Provider.Infisical.ClientID, "provider.infisical.client_id"); err != nil {
		return err
	}
	if c.Provider.Infisical.ClientSecret, err = resolveSecretValue(c.Provider.Infisical.ClientSecret, "provider.infisical.client_secret"); err != nil {
		return err
	}
	if c.Provider.Bitwarden.ClientID, err = resolveSecretValue(c.Provider.Bitwarden.ClientID, "provider.bitwarden.client_id"); err != nil {
		return err
	}
	if c.Provider.Bitwarden.ClientSecret, err = resolveSecretValue(c.Provider.Bitwarden.ClientSecret, "provider.bitwarden.client_secret"); err != nil {
		return err
	}
	if c.Provider.Bitwarden.MasterPassword, err = resolveSecretValue(c.Provider.Bitwarden.MasterPassword, "provider.bitwarden.master_password"); err != nil {
		return err
	}
	for i := range c.Notifiers.Webhooks {
		if c.Notifiers.Webhooks[i].Secret, err = resolveSecretValue(c.Notifiers.Webhooks[i].Secret, fmt.Sprintf("notifiers.webhooks[%d].secret", i)); err != nil {
			return err
		}
		for k, v := range c.Notifiers.Webhooks[i].Headers {
			resolved, err := resolveSecretValue(v, fmt.Sprintf("notifiers.webhooks[%d].headers[%q]", i, k))
			if err != nil {
				return err
			}
			c.Notifiers.Webhooks[i].Headers[k] = resolved
		}
	}
	if c.Notifiers.WebhookCallback != nil {
		if c.Notifiers.WebhookCallback.Secret, err = resolveSecretValue(c.Notifiers.WebhookCallback.Secret, "notifiers.webhook_callback.secret"); err != nil {
			return err
		}
	}
	if c.Notifiers.Telegram != nil {
		if c.Notifiers.Telegram.BotToken, err = resolveSecretValue(c.Notifiers.Telegram.BotToken, "notifiers.telegram.bot_token"); err != nil {
			return err
		}
		if c.Notifiers.Telegram.WebhookSecret, err = resolveSecretValue(c.Notifiers.Telegram.WebhookSecret, "notifiers.telegram.webhook_secret"); err != nil {
			return err
		}
	}
	if c.Notifiers.Feishu != nil {
		if c.Notifiers.Feishu.WebhookURL, err = resolveSecretValue(c.Notifiers.Feishu.WebhookURL, "notifiers.feishu.webhook_url"); err != nil {
			return err
		}
		if c.Notifiers.Feishu.Secret, err = resolveSecretValue(c.Notifiers.Feishu.Secret, "notifiers.feishu.secret"); err != nil {
			return err
		}
		if c.Notifiers.Feishu.AppID, err = resolveSecretValue(c.Notifiers.Feishu.AppID, "notifiers.feishu.app_id"); err != nil {
			return err
		}
		if c.Notifiers.Feishu.AppSecret, err = resolveSecretValue(c.Notifiers.Feishu.AppSecret, "notifiers.feishu.app_secret"); err != nil {
			return err
		}
		if c.Notifiers.Feishu.VerificationToken, err = resolveSecretValue(c.Notifiers.Feishu.VerificationToken, "notifiers.feishu.verification_token"); err != nil {
			return err
		}
		if c.Notifiers.Feishu.EncryptKey, err = resolveSecretValue(c.Notifiers.Feishu.EncryptKey, "notifiers.feishu.encrypt_key"); err != nil {
			return err
		}
	}
	return nil
}

func resolveSecretValue(raw, fieldName string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if varName, ok := strings.CutPrefix(raw, "env:"); ok {
		varName = strings.TrimSpace(varName)
		if varName == "" {
			return "", fmt.Errorf("%s: env: reference requires a variable name", fieldName)
		}
		val, found := os.LookupEnv(varName)
		if !found || strings.TrimSpace(val) == "" {
			return "", fmt.Errorf("%s: environment variable %q is not set or empty", fieldName, varName)
		}
		return val, nil
	}
	if filePath, ok := strings.CutPrefix(raw, "file:"); ok {
		filePath = strings.TrimSpace(filePath)
		if filePath == "" {
			return "", fmt.Errorf("%s: file: reference requires a file path", fieldName)
		}
		data, err := os.ReadFile(filePath)
		if err != nil {
			return "", fmt.Errorf("%s: read secret file %q: %w", fieldName, filePath, err)
		}
		val := strings.TrimRight(string(data), "\r\n")
		if strings.TrimSpace(val) == "" {
			return "", fmt.Errorf("%s: secret file %q is empty", fieldName, filePath)
		}
		return val, nil
	}
	return raw, nil
}

// ApplyDefaults fills omitted Broker configuration values with safe defaults.
func (c *Config) ApplyDefaults() {
	if c.Server.ListenAddr == "" {
		c.Server.ListenAddr = ":8080"
	}
	c.Server.ExternalURL = strings.TrimRight(strings.TrimSpace(c.Server.ExternalURL), "/")
	if c.Server.RequestDefaultTTL <= 0 {
		c.Server.RequestDefaultTTL = 5 * time.Minute
	}
	if c.Server.RequestMaxTTL <= 0 {
		c.Server.RequestMaxTTL = 30 * time.Minute
	}
	if c.Server.GrantTTL <= 0 {
		c.Server.GrantTTL = 60 * time.Second
	}
	if c.Server.CommandReportTimeout <= 0 {
		c.Server.CommandReportTimeout = time.Hour
	}
	if c.Database.Path == "" {
		c.Database.Path = "goatwarden.db"
	}
	if c.Log.Level == "" {
		c.Log.Level = "info"
	}
	if c.Web.SessionTTL == 0 {
		c.Web.SessionTTL = 12 * time.Hour
	}
	if c.Provider.Type == "" {
		c.Provider.Type = "memory"
	} else {
		c.Provider.Type = strings.ToLower(strings.TrimSpace(c.Provider.Type))
	}
	switch c.Provider.Type {
	case "infisical":
		for name, ns := range c.Provider.Namespaces {
			if strings.TrimSpace(ns.SecretPath) == "" {
				ns.SecretPath = "/"
				c.Provider.Namespaces[name] = ns
			}
		}
	case "bitwarden":
		if strings.TrimSpace(c.Provider.Bitwarden.AuthMode) == "" {
			c.Provider.Bitwarden.AuthMode = "api_key"
		} else {
			c.Provider.Bitwarden.AuthMode = strings.ToLower(strings.TrimSpace(c.Provider.Bitwarden.AuthMode))
		}
		for name, ns := range c.Provider.Namespaces {
			if strings.TrimSpace(ns.Mode) == "" {
				ns.Mode = "item"
			} else {
				ns.Mode = strings.ToLower(strings.TrimSpace(ns.Mode))
			}
			c.Provider.Namespaces[name] = ns
		}
	}
	if c.Notifiers.Timeout == 0 {
		c.Notifiers.Timeout = 5 * time.Second
	}
	if c.Notifiers.Telegram != nil {
		if strings.TrimSpace(c.Notifiers.Telegram.APIBaseURL) == "" {
			c.Notifiers.Telegram.APIBaseURL = "https://api.telegram.org"
		}
		c.Notifiers.Telegram.ChatIDs = mergeUniqueStrings(c.Notifiers.Telegram.ChatID, c.Notifiers.Telegram.ChatIDs)
	}
}

// ConfiguredNamespaces returns the sorted, deduplicated list of logical Namespaces
// configured under provider.namespaces (plus provider.static for the memory provider).
func (p ProviderConfig) ConfiguredNamespaces() []string {
	seen := make(map[string]struct{}, len(p.Namespaces)+len(p.Static))
	for ns := range p.Namespaces {
		if trimmed := strings.TrimSpace(ns); trimmed != "" {
			seen[trimmed] = struct{}{}
		}
	}
	providerType := strings.ToLower(strings.TrimSpace(p.Type))
	if providerType == "" || providerType == "memory" {
		for ns := range p.Static {
			if trimmed := strings.TrimSpace(ns); trimmed != "" {
				seen[trimmed] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for ns := range seen {
		out = append(out, ns)
	}
	slices.Sort(out)
	return out
}

// BuildEngine compiles the configured Policy Rules into a Policy Engine.
func (p PolicyConfig) BuildEngine() (*policy.Engine, error) {
	rules := make([]policy.Rule, 0, len(p.Rules))
	for _, r := range p.Rules {
		rules = append(rules, policy.Rule{
			Name:         r.Name,
			Agents:       r.Agents,
			AgentTags:    r.AgentTags,
			SecretRefs:   r.SecretRefs,
			Modes:        r.Modes,
			CommandRegex: r.CommandRegex,
			Effect:       policy.Decision(r.Effect),
			AllowLease:   r.AllowLease,
			MaxLeaseTTL:  r.MaxLeaseTTL,
			MaxRisk:      r.MaxRisk,
		})
	}
	return policy.NewEngine(rules)
}

// Validate checks required Broker configuration invariants.
func (c *Config) Validate() error {
	if c.Server.ExternalURL != "" {
		if err := validateHTTPURL(c.Server.ExternalURL, "server.external_url"); err != nil {
			return err
		}
	}
	if c.Server.RequestDefaultTTL > c.Server.RequestMaxTTL {
		return fmt.Errorf("server.request_default_ttl (%s) exceeds server.request_max_ttl (%s)",
			c.Server.RequestDefaultTTL, c.Server.RequestMaxTTL)
	}
	if c.Web.SessionTTL < 0 {
		return fmt.Errorf("web.session_ttl (%s) must be positive", c.Web.SessionTTL)
	}
	if strings.TrimSpace(c.Web.SessionSecret) == "replace-with-32-byte-random-hex-session-secret" {
		return fmt.Errorf("web.session_secret must not use the example value")
	}
	seenApprovers := make(map[string]struct{}, len(c.Approvers))
	seenTokens := make(map[string]struct{}, len(c.Approvers))
	for i, a := range c.Approvers {
		if a.ID == "" {
			return fmt.Errorf("approvers[%d].id must not be empty", i)
		}
		if a.Token == "" || strings.TrimSpace(a.Token) != a.Token || a.Token == "replace-with-strong-random-approver-token" {
			return fmt.Errorf("approvers[%d].token must be set to a non-example value without surrounding whitespace", i)
		}
		if _, dup := seenTokens[a.Token]; dup {
			return fmt.Errorf("approvers[%d].token must not be shared by multiple Approvers", i)
		}
		seenTokens[a.Token] = struct{}{}
		if _, dup := seenApprovers[a.ID]; dup {
			return fmt.Errorf("duplicate approver id %q", a.ID)
		}
		seenApprovers[a.ID] = struct{}{}
	}
	if _, err := c.Policy.BuildEngine(); err != nil {
		return err
	}
	if err := c.validateProvider(); err != nil {
		return err
	}
	if err := c.validateNotifiers(); err != nil {
		return err
	}
	return nil
}

func (c *Config) validateNotifiers() error {
	if c.Notifiers.Timeout < 0 {
		return fmt.Errorf("notifiers.timeout must not be negative")
	}
	for i, wh := range c.Notifiers.Webhooks {
		if err := validateHTTPURL(wh.URL, fmt.Sprintf("notifiers.webhooks[%d].url", i)); err != nil {
			return err
		}
		if wh.Timeout < 0 {
			return fmt.Errorf("notifiers.webhooks[%d].timeout must not be negative", i)
		}
		for _, ev := range wh.Events {
			switch strings.ToLower(strings.TrimSpace(ev)) {
			case "", "*", "all", "pending", "approved", "denied", "expired",
				"access_request.pending", "access_request.approved", "access_request.denied", "access_request.expired":
			default:
				return fmt.Errorf("notifiers.webhooks[%d].events: unsupported event %q", i, ev)
			}
		}
	}
	if tg := c.Notifiers.Telegram; tg != nil {
		if strings.TrimSpace(tg.BotToken) == "" {
			return fmt.Errorf("notifiers.telegram.bot_token must not be empty")
		}
		chatIDs := mergeUniqueStrings(tg.ChatID, tg.ChatIDs)
		if len(chatIDs) == 0 {
			return fmt.Errorf("notifiers.telegram requires at least one chat_id or chat_ids entry")
		}
		if err := validateHTTPURL(tg.APIBaseURL, "notifiers.telegram.api_base_url"); err != nil {
			return err
		}
		if tg.Timeout < 0 {
			return fmt.Errorf("notifiers.telegram.timeout must not be negative")
		}
		if rm := strings.ToLower(strings.TrimSpace(tg.ReceiveMode)); rm != "" && rm != "polling" && rm != "webhook" && rm != "none" {
			return fmt.Errorf("notifiers.telegram.receive_mode must be polling, webhook, or none")
		}
	}
	if wc := c.Notifiers.WebhookCallback; wc != nil {
		if strings.TrimSpace(wc.Secret) == "" {
			return fmt.Errorf("notifiers.webhook_callback.secret must not be empty")
		}
	}
	if fs := c.Notifiers.Feishu; fs != nil {
		isApp := strings.TrimSpace(fs.AppID) != "" || strings.TrimSpace(fs.AppSecret) != ""
		if isApp {
			if strings.TrimSpace(fs.AppID) == "" || strings.TrimSpace(fs.AppSecret) == "" {
				return fmt.Errorf("notifiers.feishu app mode requires both app_id and app_secret")
			}
			if len(fs.ChatIDs) == 0 && len(fs.OpenIDs) == 0 {
				return fmt.Errorf("notifiers.feishu app mode requires at least one chat_ids or open_ids entry")
			}
			if rm := strings.ToLower(strings.TrimSpace(fs.ReceiveMode)); rm != "" && rm != "websocket" && rm != "webhook" && rm != "none" {
				return fmt.Errorf("notifiers.feishu.receive_mode must be websocket, webhook, or none")
			}
			if strings.TrimSpace(fs.BaseURL) != "" {
				if err := validateHTTPURL(fs.BaseURL, "notifiers.feishu.base_url"); err != nil {
					return err
				}
			}
		} else {
			if err := validateHTTPURL(fs.WebhookURL, "notifiers.feishu.webhook_url"); err != nil {
				return err
			}
		}
		if fs.Timeout < 0 {
			return fmt.Errorf("notifiers.feishu.timeout must not be negative")
		}
	}
	return nil
}

func validateHTTPURL(raw, fieldName string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("%s must not be empty", fieldName)
	}
	parsedURL, err := url.Parse(trimmed)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		return fmt.Errorf("%s must be a valid http or https URL", fieldName)
	}
	return nil
}

func mergeUniqueStrings(single string, list []string) []string {
	seen := make(map[string]struct{}, len(list)+1)
	out := make([]string, 0, len(list)+1)
	if trimmed := strings.TrimSpace(single); trimmed != "" {
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	for _, s := range list {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; ok {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func (c *Config) validateProvider() error {
	switch strings.ToLower(strings.TrimSpace(c.Provider.Type)) {
	case "", "memory":
		return nil
	case "local":
		key, err := hex.DecodeString(c.Provider.Local.Key)
		defer clear(key)
		if err != nil || len(key) != 32 {
			return fmt.Errorf("provider.local.key must be 64 hexadecimal characters")
		}
		if err := ValidateLocalPaths(c.Database.Path, c.Provider.Local.Path); err != nil {
			return err
		}
		if len(c.Provider.Namespaces) == 0 {
			return fmt.Errorf("provider.namespaces must define at least one namespace for local provider")
		}
		for name, ns := range c.Provider.Namespaces {
			if err := provider.ValidateNamespaceName(name); err != nil {
				return fmt.Errorf("invalid local namespace name")
			}
			if hasInfisicalNamespaceFields(ns) || hasBitwardenNamespaceFields(ns) {
				return fmt.Errorf("local namespaces do not accept external location fields")
			}
		}
		return nil
	case "infisical":
		if err := validateHTTPURL(c.Provider.Infisical.BaseURL, "provider.infisical.base_url"); err != nil {
			return err
		}
		if id := strings.TrimSpace(c.Provider.Infisical.ClientID); id == "" || id == "replace-with-infisical-universal-auth-client-id" {
			return fmt.Errorf("provider.infisical.client_id must be set to a non-example value")
		}
		if secret := strings.TrimSpace(c.Provider.Infisical.ClientSecret); secret == "" || secret == "replace-with-infisical-universal-auth-client-secret" {
			return fmt.Errorf("provider.infisical.client_secret must be set to a non-example value")
		}
		if len(c.Provider.Namespaces) == 0 {
			return fmt.Errorf("provider.namespaces must define at least one namespace for infisical provider")
		}
		for name, ns := range c.Provider.Namespaces {
			if err := provider.ValidateNamespaceName(name); err != nil {
				return fmt.Errorf("provider.namespaces[%q]: %w", name, err)
			}
			if hasBitwardenNamespaceFields(ns) {
				return fmt.Errorf("provider.namespaces[%q]: bitwarden namespace fields are not valid for infisical provider", name)
			}
			if id := strings.TrimSpace(ns.WorkspaceID); id == "" || id == "00000000-0000-0000-0000-000000000000" {
				return fmt.Errorf("provider.namespaces[%q].workspace_id must be set to a non-example value", name)
			}
			if strings.TrimSpace(ns.Environment) == "" {
				return fmt.Errorf("provider.namespaces[%q].environment must not be empty", name)
			}
			if !strings.HasPrefix(ns.SecretPath, "/") {
				return fmt.Errorf("provider.namespaces[%q].secret_path must start with '/'", name)
			}
		}
		return nil
	case "bitwarden":
		return c.validateBitwardenProvider()
	default:
		return fmt.Errorf("unsupported provider.type %q", c.Provider.Type)
	}
}

// ValidateLocalPaths prevents the independent secret database from aliasing the Broker database.
func ValidateLocalPaths(brokerPath, localPath string) error {
	if strings.TrimSpace(localPath) == "" || strings.Contains(localPath, ":") || strings.Contains(localPath, "?") {
		return fmt.Errorf("provider.local.path must be a filesystem path")
	}
	if brokerPath == "" {
		brokerPath = "goatwarden.db"
	}
	first, err := canonicalDatabasePath(brokerPath)
	if err != nil {
		return fmt.Errorf("cannot resolve database path")
	}
	second, err := canonicalDatabasePath(localPath)
	if err != nil {
		return fmt.Errorf("cannot resolve local database path")
	}
	if first == second {
		return fmt.Errorf("provider.local.path must differ from database.path")
	}
	if a, err := os.Stat(first); err == nil {
		if b, err := os.Stat(second); err == nil && os.SameFile(a, b) {
			return fmt.Errorf("provider.local.path must differ from database.path")
		}
	}
	return nil
}

func canonicalDatabasePath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved, nil
	}
	parent := filepath.Dir(abs)
	if parent == abs {
		return abs, nil
	}
	resolved, err := canonicalDatabasePath(parent)
	if err != nil {
		return "", err
	}
	return filepath.Join(resolved, filepath.Base(abs)), nil
}

func hasBitwardenNamespaceFields(ns NamespaceConfig) bool {
	return strings.TrimSpace(ns.Folder) != "" ||
		strings.TrimSpace(ns.FolderID) != "" ||
		strings.TrimSpace(ns.OrganizationID) != "" ||
		strings.TrimSpace(ns.Collection) != "" ||
		strings.TrimSpace(ns.CollectionID) != "" ||
		strings.TrimSpace(ns.Item) != "" ||
		strings.TrimSpace(ns.ItemID) != "" ||
		strings.TrimSpace(ns.Mode) != "" ||
		strings.TrimSpace(ns.Field) != ""
}

func hasInfisicalNamespaceFields(ns NamespaceConfig) bool {
	return strings.TrimSpace(ns.WorkspaceID) != "" ||
		strings.TrimSpace(ns.Environment) != "" ||
		strings.TrimSpace(ns.SecretPath) != ""
}

func (c *Config) validateBitwardenProvider() error {
	bw := c.Provider.Bitwarden
	baseURL := strings.TrimSpace(bw.BaseURL)
	identityURL := strings.TrimSpace(bw.IdentityURL)
	apiURL := strings.TrimSpace(bw.APIURL)

	if baseURL == "" && (identityURL == "" || apiURL == "") {
		return fmt.Errorf("provider.bitwarden requires base_url or both identity_url and api_url")
	}
	if baseURL != "" {
		if err := validateHTTPURL(baseURL, "provider.bitwarden.base_url"); err != nil {
			return err
		}
	}
	if identityURL != "" {
		if err := validateHTTPURL(identityURL, "provider.bitwarden.identity_url"); err != nil {
			return err
		}
	}
	if apiURL != "" {
		if err := validateHTTPURL(apiURL, "provider.bitwarden.api_url"); err != nil {
			return err
		}
	}
	if bw.Timeout < 0 {
		return fmt.Errorf("provider.bitwarden.timeout must not be negative")
	}

	authMode := strings.ToLower(strings.TrimSpace(bw.AuthMode))
	if authMode == "" {
		authMode = "api_key"
	}
	switch authMode {
	case "api_key":
		if id := strings.TrimSpace(bw.ClientID); id == "" || id == "replace-with-bitwarden-client-id" {
			return fmt.Errorf("provider.bitwarden.client_id must be set to a non-example value when auth_mode is api_key")
		}
		if sec := strings.TrimSpace(bw.ClientSecret); sec == "" || sec == "replace-with-bitwarden-client-secret" {
			return fmt.Errorf("provider.bitwarden.client_secret must be set to a non-example value when auth_mode is api_key")
		}
	case "password":
		if strings.TrimSpace(bw.Email) == "" {
			return fmt.Errorf("provider.bitwarden.email must not be empty when auth_mode is password")
		}
	default:
		return fmt.Errorf("provider.bitwarden.auth_mode must be api_key or password, got %q", bw.AuthMode)
	}

	if mp := strings.TrimSpace(bw.MasterPassword); mp == "" || mp == "replace-with-bitwarden-master-password" {
		return fmt.Errorf("provider.bitwarden.master_password must be set to a non-example value")
	}

	if len(c.Provider.Namespaces) == 0 {
		return fmt.Errorf("provider.namespaces must define at least one namespace for bitwarden provider")
	}
	for name, ns := range c.Provider.Namespaces {
		if err := provider.ValidateNamespaceName(name); err != nil {
			return fmt.Errorf("provider.namespaces[%q]: %w", name, err)
		}
		if hasInfisicalNamespaceFields(ns) {
			return fmt.Errorf("provider.namespaces[%q]: infisical namespace fields are not valid for bitwarden provider", name)
		}
		hasFolder := strings.TrimSpace(ns.Folder) != "" || strings.TrimSpace(ns.FolderID) != ""
		if strings.TrimSpace(ns.Folder) != "" && strings.TrimSpace(ns.FolderID) != "" {
			return fmt.Errorf("provider.namespaces[%q]: folder and folder_id are mutually exclusive", name)
		}
		hasCollection := strings.TrimSpace(ns.Collection) != "" || strings.TrimSpace(ns.CollectionID) != ""
		if strings.TrimSpace(ns.Collection) != "" && strings.TrimSpace(ns.CollectionID) != "" {
			return fmt.Errorf("provider.namespaces[%q]: collection and collection_id are mutually exclusive", name)
		}
		if hasFolder && hasCollection {
			return fmt.Errorf("provider.namespaces[%q]: folder and collection scopes cannot be combined", name)
		}
		hasOrg := strings.TrimSpace(ns.OrganizationID) != ""
		hasItem := strings.TrimSpace(ns.Item) != "" || strings.TrimSpace(ns.ItemID) != ""
		if strings.TrimSpace(ns.Item) != "" && strings.TrimSpace(ns.ItemID) != "" {
			return fmt.Errorf("provider.namespaces[%q]: item and item_id are mutually exclusive", name)
		}
		if !hasFolder && !hasCollection && !hasOrg && !hasItem {
			return fmt.Errorf("provider.namespaces[%q]: requires at least one scope locator (folder/folder_id, collection/collection_id, organization_id, or item/item_id)", name)
		}

		mode := strings.ToLower(strings.TrimSpace(ns.Mode))
		if mode == "" {
			mode = "item"
		}
		switch mode {
		case "item":
			if err := provider.ValidateBitwardenItemField(ns.Field); err != nil {
				if err == provider.ErrUnsupportedBitwardenItemField {
					err = fmt.Errorf("unsupported value %q (expected auto, password, username, notes, uri, totp, or field:<name>)", ns.Field)
				}
				return fmt.Errorf("provider.namespaces[%q].field: %w", name, err)
			}
		case "fields":
			if !hasItem {
				return fmt.Errorf("provider.namespaces[%q]: mode \"fields\" requires item or item_id", name)
			}
			if strings.TrimSpace(ns.Field) != "" {
				return fmt.Errorf("provider.namespaces[%q]: field is only supported when mode is \"item\"", name)
			}
		default:
			return fmt.Errorf("provider.namespaces[%q].mode must be item or fields, got %q", name, ns.Mode)
		}
	}
	return nil
}
