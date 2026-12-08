package bitwarden

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/google/uuid"
)

const (
	defaultTimeout     = 15 * time.Second
	defaultRefreshSkew = 30 * time.Second
	defaultUserAgent   = "Goatwarden/1.0"
	defaultDeviceType  = "8" // Linux Desktop; universally accepted by Bitwarden, Vaultwarden, and NodeWarden
	defaultDeviceName  = "goatwarden"
)

// AuthMode selects how the client obtains an OAuth2 access token from the Identity endpoint.
const (
	AuthModeAPIKey   = "api_key"
	AuthModePassword = "password"
)

// ResolveEndpoints computes the Bitwarden Identity and API base URLs from base_url
// and optional explicit identity_url / api_url overrides.
func ResolveEndpoints(baseURL, identityURL, apiURL string) (resolvedIdentity string, resolvedAPI string, err error) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	idOverride := strings.TrimRight(strings.TrimSpace(identityURL), "/")
	apiOverride := strings.TrimRight(strings.TrimSpace(apiURL), "/")

	if base == "" && (idOverride == "" || apiOverride == "") {
		return "", "", fmt.Errorf("bitwarden requires base_url or both identity_url and api_url")
	}

	if base != "" {
		u, parseErr := url.Parse(base)
		if parseErr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return "", "", fmt.Errorf("bitwarden base_url must be a valid http or https URL")
		}
		host := strings.ToLower(u.Hostname())
		switch host {
		case "bitwarden.com", "vault.bitwarden.com":
			resolvedIdentity = "https://identity.bitwarden.com"
			resolvedAPI = "https://api.bitwarden.com"
		case "bitwarden.eu", "vault.bitwarden.eu":
			resolvedIdentity = "https://identity.bitwarden.eu"
			resolvedAPI = "https://api.bitwarden.eu"
		default:
			resolvedIdentity = base + "/identity"
			resolvedAPI = base + "/api"
		}
	}

	if idOverride != "" {
		if err := validateHTTPURL(idOverride, "identity_url"); err != nil {
			return "", "", err
		}
		resolvedIdentity = idOverride
	}
	if apiOverride != "" {
		if err := validateHTTPURL(apiOverride, "api_url"); err != nil {
			return "", "", err
		}
		resolvedAPI = apiOverride
	}
	return resolvedIdentity, resolvedAPI, nil
}

func validateHTTPURL(raw, field string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("bitwarden %s must be a valid http or https URL", field)
	}
	return nil
}

// ClientOptions configures a Bitwarden HTTP protocol client.
type ClientOptions struct {
	BaseURL        string
	IdentityURL    string
	APIURL         string
	AuthMode       string
	ClientID       string
	ClientSecret   string
	Email          string
	MasterPassword string
	Clock          clock.Clock
	HTTPClient     *http.Client
	Timeout        time.Duration
	RefreshSkew    time.Duration
	DeviceID       string
}

// Client handles OAuth2 token acquisition, KDF metadata lookup, and encrypted vault
// synchronization against Bitwarden, Vaultwarden, and NodeWarden servers.
type Client struct {
	identityClient *resty.Client
	apiClient      *resty.Client
	authMode       string
	clientID       string
	clientSecret   string
	email          string
	masterPassword string
	deviceID       string
	clock          clock.Clock
	refreshSkew    time.Duration

	tokenMu     sync.Mutex
	token       string
	refreshAt   time.Time
	tokenKDF    *KDFConfig
	tokenKey    string
	tokenPriv   string
	cachedPreKDF *KDFConfig
}

type preloginRequest struct {
	Email string `json:"email"`
}

type preloginResponse struct {
	Kdf            *int `json:"kdf"`
	KdfIterations  *int `json:"kdfIterations"`
	KdfMemory      *int `json:"kdfMemory"`
	KdfParallelism *int `json:"kdfParallelism"`
}

type tokenResponse struct {
	AccessToken    string `json:"access_token"`
	ExpiresIn      int64  `json:"expires_in"`
	TokenType      string `json:"token_type"`
	Key            string `json:"Key"`
	PrivateKey     string `json:"PrivateKey"`
	Kdf            *int   `json:"Kdf"`
	KdfIterations  *int   `json:"KdfIterations"`
	KdfMemory      *int   `json:"KdfMemory"`
	KdfParallelism *int   `json:"KdfParallelism"`
}

// SyncResponse models the encrypted payload returned by GET /api/sync.
type SyncResponse struct {
	Profile     SyncProfile      `json:"profile"`
	Folders     []SyncFolder     `json:"folders"`
	Collections []SyncCollection `json:"collections"`
	Ciphers     []SyncCipher     `json:"ciphers"`
}

type SyncProfile struct {
	ID            string             `json:"id"`
	Email         string             `json:"email"`
	Key           string             `json:"key"`
	PrivateKey    string             `json:"privateKey"`
	Organizations []SyncOrganization `json:"organizations"`
}

type SyncOrganization struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Key     string `json:"key"`
	Enabled bool   `json:"enabled"`
	Status  int    `json:"status"`
}

type SyncFolder struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type SyncCollection struct {
	ID             string `json:"id"`
	OrganizationID string `json:"organizationId"`
	Name           string `json:"name"`
	ReadOnly       bool   `json:"readOnly"`
	HidePasswords  bool   `json:"hidePasswords"`
}

const (
	CipherTypeLogin      = 1
	CipherTypeSecureNote = 2
	CipherTypeCard       = 3
	CipherTypeIdentity   = 4
)

type SyncCipher struct {
	ID             string            `json:"id"`
	Type           int               `json:"type"`
	FolderID       *string           `json:"folderId"`
	OrganizationID *string           `json:"organizationId"`
	CollectionIDs  []string          `json:"collectionIds"`
	Name           string            `json:"name"`
	Notes          *string           `json:"notes"`
	Key            *string           `json:"key"`
	DeletedDate    *string           `json:"deletedDate"`
	Login          *SyncCipherLogin  `json:"login"`
	Fields         []SyncCipherField `json:"fields"`
}

type SyncCipherLogin struct {
	Username *string         `json:"username"`
	Password *string         `json:"password"`
	TOTP     *string         `json:"totp"`
	URIs     []SyncCipherURI `json:"uris"`
}

type SyncCipherURI struct {
	URI *string `json:"uri"`
}

type SyncCipherField struct {
	Name  *string `json:"name"`
	Value *string `json:"value"`
	Type  int     `json:"type"`
}

// NewClient constructs a concurrency-safe Bitwarden protocol client.
func NewClient(opts ClientOptions) (*Client, error) {
	identityURL, apiURL, err := ResolveEndpoints(opts.BaseURL, opts.IdentityURL, opts.APIURL)
	if err != nil {
		return nil, err
	}

	authMode := strings.ToLower(strings.TrimSpace(opts.AuthMode))
	if authMode == "" {
		authMode = AuthModeAPIKey
	}
	clientID := strings.TrimSpace(opts.ClientID)
	clientSecret := strings.TrimSpace(opts.ClientSecret)
	email := NormalizeEmail(opts.Email)
	masterPassword := opts.MasterPassword

	if masterPassword == "" {
		return nil, fmt.Errorf("bitwarden master_password is required")
	}

	switch authMode {
	case AuthModeAPIKey:
		if clientID == "" {
			return nil, fmt.Errorf("bitwarden client_id is required for api_key auth")
		}
		if clientSecret == "" {
			return nil, fmt.Errorf("bitwarden client_secret is required for api_key auth")
		}
	case AuthModePassword:
		if email == "" {
			return nil, fmt.Errorf("bitwarden email is required for password auth")
		}
	default:
		return nil, fmt.Errorf("unsupported bitwarden auth_mode %q", opts.AuthMode)
	}

	clk := opts.Clock
	if clk == nil {
		clk = clock.RealClock{}
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	refreshSkew := opts.RefreshSkew
	if refreshSkew <= 0 {
		refreshSkew = defaultRefreshSkew
	}
	deviceID := strings.TrimSpace(opts.DeviceID)
	if deviceID == "" {
		deviceID = uuid.NewString()
	}

	newRC := func(base string) *resty.Client {
		var rc *resty.Client
		if opts.HTTPClient != nil {
			rc = resty.NewWithClient(opts.HTTPClient)
		} else {
			rc = resty.New()
		}
		rc.SetBaseURL(base)
		rc.SetTimeout(timeout)
		rc.SetHeader("Accept", "application/json")
		rc.SetHeader("User-Agent", defaultUserAgent)
		rc.SetHeader("Bitwarden-Client-Name", "cli")
		rc.SetHeader("Bitwarden-Client-Version", "2024.10.0")
		return rc
	}

	return &Client{
		identityClient: newRC(identityURL),
		apiClient:      newRC(apiURL),
		authMode:       authMode,
		clientID:       clientID,
		clientSecret:   clientSecret,
		email:          email,
		masterPassword: masterPassword,
		deviceID:       deviceID,
		clock:          clk,
		refreshSkew:    refreshSkew,
	}, nil
}

// Prelogin fetches account KDF parameters for the given email.
func (c *Client) Prelogin(ctx context.Context, email string) (KDFConfig, error) {
	emailNorm := NormalizeEmail(email)
	if emailNorm == "" {
		return KDFConfig{}, fmt.Errorf("bitwarden prelogin requires non-empty email")
	}
	resp, err := c.identityClient.R().
		SetContext(ctx).
		SetBody(preloginRequest{Email: emailNorm}).
		Post("/accounts/prelogin")
	if err != nil {
		return KDFConfig{}, fmt.Errorf("bitwarden prelogin: %w", err)
	}
	if resp.StatusCode() < 200 || resp.StatusCode() >= 300 {
		return KDFConfig{}, fmt.Errorf("bitwarden prelogin failed with status %d", resp.StatusCode())
	}
	var parsed preloginResponse
	if err := json.Unmarshal(resp.Body(), &parsed); err != nil {
		return KDFConfig{}, fmt.Errorf("bitwarden decode prelogin response: %w", err)
	}
	return parseKDF(parsed.Kdf, parsed.KdfIterations, parsed.KdfMemory, parsed.KdfParallelism)
}

func parseKDF(kdfType, iters, mem, par *int) (KDFConfig, error) {
	cfg := KDFConfig{
		Type: KDFPBKDF2SHA256,
	}
	if kdfType != nil {
		cfg.Type = *kdfType
	}
	if iters != nil {
		cfg.Iterations = *iters
	}
	if mem != nil {
		cfg.Memory = *mem
	}
	if par != nil {
		cfg.Parallelism = *par
	}
	switch cfg.Type {
	case KDFPBKDF2SHA256:
		if cfg.Iterations <= 0 {
			return KDFConfig{}, fmt.Errorf("bitwarden kdf response missing valid pbkdf2 iterations")
		}
	case KDFArgon2id:
		if cfg.Iterations <= 0 || cfg.Memory <= 0 || cfg.Parallelism <= 0 {
			return KDFConfig{}, fmt.Errorf("bitwarden kdf response missing valid argon2id parameters")
		}
	default:
		return KDFConfig{}, fmt.Errorf("unsupported bitwarden kdf type %d", cfg.Type)
	}
	return cfg, nil
}

// TokenMeta returns any KDF/key metadata received during the latest token exchange.
func (c *Client) TokenMeta() (kdf *KDFConfig, protectedKey string, privateKey string) {
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()
	if c.tokenKDF != nil {
		cp := *c.tokenKDF
		kdf = &cp
	}
	return kdf, c.tokenKey, c.tokenPriv
}

// KDFForEmail returns cached KDF parameters from token response or prelogin, fetching
// via /accounts/prelogin if not yet known (e.g. when a server omits KDF fields from
// client_credentials responses).
func (c *Client) KDFForEmail(ctx context.Context, email string) (KDFConfig, error) {
	c.tokenMu.Lock()
	if c.tokenKDF != nil {
		cp := *c.tokenKDF
		c.tokenMu.Unlock()
		return cp, nil
	}
	if c.cachedPreKDF != nil {
		cp := *c.cachedPreKDF
		c.tokenMu.Unlock()
		return cp, nil
	}
	c.tokenMu.Unlock()

	kdf, err := c.Prelogin(ctx, email)
	if err != nil {
		return KDFConfig{}, err
	}
	c.tokenMu.Lock()
	c.cachedPreKDF = &kdf
	c.tokenMu.Unlock()
	return kdf, nil
}

// Sync fetches the encrypted vault payload from GET /api/sync, refreshing the bearer
// token automatically before expiry or once on HTTP 401.
func (c *Client) Sync(ctx context.Context) (*SyncResponse, error) {
	tok, err := c.accessToken(ctx, "")
	if err != nil {
		return nil, err
	}
	syncResp, status, err := c.doSync(ctx, tok)
	if err == nil {
		return syncResp, nil
	}
	if status != http.StatusUnauthorized {
		return nil, err
	}

	refreshedTok, refreshErr := c.accessToken(ctx, tok)
	if refreshErr != nil {
		return nil, refreshErr
	}
	syncResp, _, err = c.doSync(ctx, refreshedTok)
	return syncResp, err
}

func (c *Client) doSync(ctx context.Context, tok string) (*SyncResponse, int, error) {
	resp, err := c.apiClient.R().
		SetContext(ctx).
		SetAuthToken(tok).
		SetQueryParam("excludeDomains", "true").
		Get("/sync")
	if err != nil {
		return nil, 0, fmt.Errorf("bitwarden sync request: %w", err)
	}
	status := resp.StatusCode()
	if status < 200 || status >= 300 {
		return nil, status, fmt.Errorf("bitwarden sync failed with status %d", status)
	}
	var parsed SyncResponse
	if err := json.Unmarshal(resp.Body(), &parsed); err != nil {
		return nil, status, fmt.Errorf("bitwarden decode sync response: %w", err)
	}
	return &parsed, status, nil
}

func (c *Client) accessToken(ctx context.Context, invalidatedToken string) (string, error) {
	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()

	now := c.clock.Now().UTC()
	if c.token != "" && c.token != invalidatedToken && now.Before(c.refreshAt) {
		return c.token, nil
	}
	if invalidatedToken != "" && c.token == invalidatedToken {
		c.token = ""
		c.refreshAt = time.Time{}
	}

	tokResp, err := c.login(ctx)
	if err != nil {
		return "", err
	}
	c.token = tokResp.AccessToken
	if tokResp.Key != "" {
		c.tokenKey = tokResp.Key
	}
	if tokResp.PrivateKey != "" {
		c.tokenPriv = tokResp.PrivateKey
	}
	if tokResp.Kdf != nil || tokResp.KdfIterations != nil {
		if kdf, err := parseKDF(tokResp.Kdf, tokResp.KdfIterations, tokResp.KdfMemory, tokResp.KdfParallelism); err == nil {
			c.tokenKDF = &kdf
		}
	}

	ttl := time.Duration(tokResp.ExpiresIn) * time.Second
	if ttl <= 0 {
		c.refreshAt = now
	} else {
		skew := c.refreshSkew
		if skew >= ttl {
			skew = ttl / 2
		}
		c.refreshAt = now.Add(ttl - skew)
	}
	return c.token, nil
}

func (c *Client) login(ctx context.Context) (*tokenResponse, error) {
	form := map[string]string{
		"deviceType":       defaultDeviceType,
		"deviceIdentifier": c.deviceID,
		"deviceName":       defaultDeviceName,
	}

	req := c.identityClient.R().SetContext(ctx)

	switch c.authMode {
	case AuthModeAPIKey:
		form["grant_type"] = "client_credentials"
		form["scope"] = "api"
		form["client_id"] = c.clientID
		form["client_secret"] = c.clientSecret
	case AuthModePassword:
		kdf, err := c.Prelogin(ctx, c.email)
		if err != nil {
			return nil, err
		}
		masterKey, err := DeriveMasterKey(c.masterPassword, c.email, kdf)
		if err != nil {
			return nil, err
		}
		defer clear(masterKey)
		passwordHash, err := HashMasterPassword(masterKey, c.masterPassword)
		if err != nil {
			return nil, err
		}
		c.cachedPreKDF = &kdf

		form["grant_type"] = "password"
		form["scope"] = "api offline_access"
		form["client_id"] = "cli"
		form["username"] = c.email
		form["password"] = passwordHash
		req.SetHeader("Auth-Email", base64.RawURLEncoding.EncodeToString([]byte(c.email)))
	default:
		return nil, fmt.Errorf("unsupported bitwarden auth_mode %q", c.authMode)
	}

	resp, err := req.SetFormData(form).Post("/connect/token")
	if err != nil {
		return nil, fmt.Errorf("bitwarden token login: %w", err)
	}
	if resp.StatusCode() < 200 || resp.StatusCode() >= 300 {
		return nil, fmt.Errorf("bitwarden token login failed with status %d", resp.StatusCode())
	}
	var parsed tokenResponse
	if err := json.Unmarshal(resp.Body(), &parsed); err != nil {
		return nil, fmt.Errorf("bitwarden decode token response: %w", err)
	}
	if parsed.AccessToken == "" {
		return nil, fmt.Errorf("bitwarden token login returned empty access token")
	}
	return &parsed, nil
}
