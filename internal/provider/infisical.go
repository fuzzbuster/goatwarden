package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/goatwarden/goatwarden/internal/clock"
)

const (
	defaultInfisicalTimeout     = 15 * time.Second
	defaultInfisicalRefreshSkew = 30 * time.Second
)

// InfisicalNamespace maps a logical Broker Namespace to an Infisical
// workspaceId, environment, and secretPath without exposing them to Agents.
type InfisicalNamespace struct {
	WorkspaceID string
	Environment string
	SecretPath  string
}

// InfisicalOptions configures an InfisicalProvider.
type InfisicalOptions struct {
	BaseURL      string
	ClientID     string
	ClientSecret string
	Namespaces   map[string]InfisicalNamespace
	Clock        clock.Clock
	HTTPClient   *http.Client
	Timeout      time.Duration
	RefreshSkew  time.Duration
}

// InfisicalProvider implements SecretProvider against an Infisical OSS instance
// using Universal Auth and the /api/v3/secrets/raw API.
type InfisicalProvider struct {
	client       *resty.Client
	clientID     string
	clientSecret string
	namespaces   map[string]InfisicalNamespace
	clock        clock.Clock
	refreshSkew  time.Duration

	tokenMu   sync.Mutex
	token     string
	refreshAt time.Time
}

type universalAuthLoginRequest struct {
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"`
}

type universalAuthLoginResponse struct {
	AccessToken string `json:"accessToken"`
	ExpiresIn   int64  `json:"expiresIn"`
	TokenType   string `json:"tokenType"`
}

type rawSecretsResponse struct {
	Secrets []rawSecretItem `json:"secrets"`
}

type rawSecretItem struct {
	SecretKey   string `json:"secretKey"`
	SecretValue string `json:"secretValue"`
	SecretPath  string `json:"secretPath"`
}

// NewInfisicalProvider constructs a concurrency-safe Infisical SecretProvider adapter.
func NewInfisicalProvider(opts InfisicalOptions) (*InfisicalProvider, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if baseURL == "" {
		return nil, fmt.Errorf("infisical base_url is required")
	}
	parsedURL, err := url.Parse(baseURL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		return nil, fmt.Errorf("infisical base_url must be a valid http or https URL")
	}

	clientID := strings.TrimSpace(opts.ClientID)
	if clientID == "" {
		return nil, fmt.Errorf("infisical client_id is required")
	}
	clientSecret := strings.TrimSpace(opts.ClientSecret)
	if clientSecret == "" {
		return nil, fmt.Errorf("infisical client_secret is required")
	}

	if len(opts.Namespaces) == 0 {
		return nil, fmt.Errorf("infisical provider requires at least one configured namespace")
	}

	namespaces := make(map[string]InfisicalNamespace, len(opts.Namespaces))
	for name, ns := range opts.Namespaces {
		if err := ValidateNamespaceName(name); err != nil {
			return nil, err
		}
		ws := strings.TrimSpace(ns.WorkspaceID)
		if ws == "" {
			return nil, fmt.Errorf("namespace %q: workspace_id is required", name)
		}
		env := strings.TrimSpace(ns.Environment)
		if env == "" {
			return nil, fmt.Errorf("namespace %q: environment is required", name)
		}
		secretPath := strings.TrimSpace(ns.SecretPath)
		if secretPath == "" {
			secretPath = "/"
		}
		if !strings.HasPrefix(secretPath, "/") {
			return nil, fmt.Errorf("namespace %q: secret_path must start with '/'", name)
		}
		namespaces[name] = InfisicalNamespace{
			WorkspaceID: ws,
			Environment: env,
			SecretPath:  secretPath,
		}
	}

	clk := opts.Clock
	if clk == nil {
		clk = clock.RealClock{}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultInfisicalTimeout
	}
	refreshSkew := opts.RefreshSkew
	if refreshSkew <= 0 {
		refreshSkew = defaultInfisicalRefreshSkew
	}

	var rc *resty.Client
	if opts.HTTPClient != nil {
		rc = resty.NewWithClient(opts.HTTPClient)
	} else {
		rc = resty.New()
	}
	rc.SetBaseURL(baseURL)
	rc.SetTimeout(timeout)
	rc.SetHeader("Accept", "application/json")

	return &InfisicalProvider{
		client:       rc,
		clientID:     clientID,
		clientSecret: clientSecret,
		namespaces:   namespaces,
		clock:        clk,
		refreshSkew:  refreshSkew,
	}, nil
}

// ValidateNamespaceName checks that a logical Broker Namespace has no leading/trailing
// slash or malformed path segments.
func ValidateNamespaceName(name string) error {
	if name == "" {
		return fmt.Errorf("invalid namespace: empty")
	}
	if strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") {
		return fmt.Errorf("invalid namespace %q: leading or trailing slash", name)
	}
	for _, seg := range strings.Split(name, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("invalid namespace %q: malformed segment", name)
		}
	}
	return nil
}

// ListSecrets returns sorted secret key names (metadata only, never values)
// for the configured Broker Namespace.
func (p *InfisicalProvider) ListSecrets(ctx context.Context, namespace string) ([]string, error) {
	nsCfg, ok := p.namespaces[namespace]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrNamespaceNotFound, namespace)
	}

	items, err := p.fetchRawSecrets(ctx, namespace, nsCfg)
	if err != nil {
		return nil, err
	}
	defer clear(items)

	seen := make(map[string]struct{}, len(items))
	keys := make([]string, 0, len(items))
	for i := range items {
		key := items[i].SecretKey
		items[i].SecretValue = ""
		if key == "" {
			continue
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys, nil
}

// FetchSecrets fetches values for the exact requested key names within the
// configured Broker Namespace.
func (p *InfisicalProvider) FetchSecrets(ctx context.Context, namespace string, keys []string) (map[string]string, error) {
	nsCfg, ok := p.namespaces[namespace]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrNamespaceNotFound, namespace)
	}
	if len(keys) == 0 {
		return map[string]string{}, nil
	}

	items, err := p.fetchRawSecrets(ctx, namespace, nsCfg)
	if err != nil {
		return nil, err
	}

	available := make(map[string]string, len(items))
	for _, item := range items {
		if item.SecretKey != "" {
			available[item.SecretKey] = item.SecretValue
		}
	}

	out := make(map[string]string, len(keys))
	for _, k := range keys {
		val, exists := available[k]
		if !exists {
			return nil, fmt.Errorf("%w: %s/%s", ErrSecretNotFound, namespace, k)
		}
		out[k] = val
	}
	return out, nil
}

func (p *InfisicalProvider) fetchRawSecrets(ctx context.Context, namespace string, nsCfg InfisicalNamespace) ([]rawSecretItem, error) {
	tok, err := p.accessToken(ctx, "")
	if err != nil {
		return nil, err
	}
	items, status, err := p.doFetchRawSecrets(ctx, namespace, nsCfg, tok)
	if err == nil {
		return items, nil
	}
	if status != http.StatusUnauthorized {
		return nil, err
	}

	refreshedTok, refreshErr := p.accessToken(ctx, tok)
	if refreshErr != nil {
		return nil, refreshErr
	}
	items, _, err = p.doFetchRawSecrets(ctx, namespace, nsCfg, refreshedTok)
	return items, err
}

func (p *InfisicalProvider) doFetchRawSecrets(
	ctx context.Context,
	namespace string,
	nsCfg InfisicalNamespace,
	tok string,
) ([]rawSecretItem, int, error) {
	resp, err := p.client.R().
		SetContext(ctx).
		SetAuthToken(tok).
		SetQueryParams(map[string]string{
			"workspaceId": nsCfg.WorkspaceID,
			"environment": nsCfg.Environment,
			"secretPath":  nsCfg.SecretPath,
		}).
		Get("/api/v3/secrets/raw")
	if err != nil {
		return nil, 0, fmt.Errorf("infisical fetch secrets for namespace %q: %w", namespace, err)
	}
	status := resp.StatusCode()
	if status < 200 || status >= 300 {
		return nil, status, fmt.Errorf("infisical fetch secrets for namespace %q failed with status %d", namespace, status)
	}
	var parsed rawSecretsResponse
	if err := json.Unmarshal(resp.Body(), &parsed); err != nil {
		return nil, status, fmt.Errorf("infisical decode secrets response for namespace %q: %w", namespace, err)
	}
	if parsed.Secrets == nil {
		return nil, status, fmt.Errorf("infisical secrets response for namespace %q missing secrets list", namespace)
	}
	return parsed.Secrets, status, nil
}

func (p *InfisicalProvider) accessToken(ctx context.Context, invalidatedToken string) (string, error) {
	p.tokenMu.Lock()
	defer p.tokenMu.Unlock()

	now := p.clock.Now().UTC()
	if p.token != "" && p.token != invalidatedToken && now.Before(p.refreshAt) {
		return p.token, nil
	}
	if invalidatedToken != "" && p.token == invalidatedToken {
		p.token = ""
		p.refreshAt = time.Time{}
	}

	tok, ttl, err := p.login(ctx)
	if err != nil {
		return "", err
	}
	p.token = tok
	if ttl <= 0 {
		p.refreshAt = now
	} else {
		skew := p.refreshSkew
		if skew >= ttl {
			skew = ttl / 2
		}
		p.refreshAt = now.Add(ttl - skew)
	}
	return p.token, nil
}

func (p *InfisicalProvider) login(ctx context.Context) (string, time.Duration, error) {
	resp, err := p.client.R().
		SetContext(ctx).
		SetBody(universalAuthLoginRequest{
			ClientID:     p.clientID,
			ClientSecret: p.clientSecret,
		}).
		Post("/api/v1/auth/universal-auth/login")
	if err != nil {
		return "", 0, fmt.Errorf("infisical universal auth login: %w", err)
	}
	if resp.StatusCode() < 200 || resp.StatusCode() >= 300 {
		return "", 0, fmt.Errorf("infisical universal auth login failed with status %d", resp.StatusCode())
	}
	var parsed universalAuthLoginResponse
	if err := json.Unmarshal(resp.Body(), &parsed); err != nil {
		return "", 0, fmt.Errorf("infisical decode universal auth login response: %w", err)
	}
	if parsed.AccessToken == "" {
		return "", 0, fmt.Errorf("infisical universal auth login returned empty access token")
	}
	return parsed.AccessToken, time.Duration(parsed.ExpiresIn) * time.Second, nil
}
