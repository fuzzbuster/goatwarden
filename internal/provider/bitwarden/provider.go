package bitwarden

import (
	"context"
	"crypto/rsa"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/provider"
)

const (
	// ModeItem maps each matched cipher in scope to one secret key (cipher name -> value).
	ModeItem = "item"
	// ModeFields maps custom fields of a single matched cipher to secret keys (field name -> field value).
	ModeFields = "fields"
)

// NamespaceConfig maps a logical Broker Namespace to a Bitwarden/Vaultwarden/NodeWarden
// folder, organization/collection, or single item without exposing internal IDs to Agents.
type NamespaceConfig struct {
	Folder         string
	FolderID       string
	OrganizationID string
	Collection     string
	CollectionID   string
	Item           string
	ItemID         string
	Mode           string
	Field          string
}

// Options configures a Bitwarden SecretProvider adapter.
type Options struct {
	BaseURL        string
	IdentityURL    string
	APIURL         string
	AuthMode       string
	ClientID       string
	ClientSecret   string
	Email          string
	MasterPassword string
	Namespaces     map[string]NamespaceConfig
	Clock          clock.Clock
	HTTPClient     *http.Client
	Timeout        time.Duration
	RefreshSkew    time.Duration
	DeviceID       string
}

var _ provider.SecretProvider = (*Provider)(nil)

// Provider implements provider.SecretProvider against Bitwarden, Vaultwarden,
// and NodeWarden using client-side zero-knowledge E2EE decryption strictly in memory.
type Provider struct {
	client         *Client
	email          string
	masterPassword string
	timeout        time.Duration
	clock          clock.Clock
	namespaces     map[string]NamespaceConfig

	syncMu   sync.Mutex
	inFlight *syncCall

	keyMu          sync.Mutex
	derivedEmail   string
	derivedProtKey string
	derivedPrivKey string
	userSymKey     *SymmetricKey
	rsaPrivKey     *rsa.PrivateKey
	orgKeys        map[string]*SymmetricKey
	orgCiphertexts map[string]string
}

type syncCall struct {
	done chan struct{}
	resp *SyncResponse
	err  error
}

// New constructs a concurrency-safe Bitwarden SecretProvider adapter.
func New(opts Options) (*Provider, error) {
	if len(opts.Namespaces) == 0 {
		return nil, fmt.Errorf("bitwarden provider requires at least one configured namespace")
	}

	namespaces := make(map[string]NamespaceConfig, len(opts.Namespaces))
	for name, ns := range opts.Namespaces {
		if err := provider.ValidateNamespaceName(name); err != nil {
			return nil, err
		}
		normalized, err := normalizeAndValidateNamespace(name, ns)
		if err != nil {
			return nil, err
		}
		namespaces[name] = normalized
	}

	client, err := NewClient(ClientOptions{
		BaseURL:        opts.BaseURL,
		IdentityURL:    opts.IdentityURL,
		APIURL:         opts.APIURL,
		AuthMode:       opts.AuthMode,
		ClientID:       opts.ClientID,
		ClientSecret:   opts.ClientSecret,
		Email:          opts.Email,
		MasterPassword: opts.MasterPassword,
		Clock:          opts.Clock,
		HTTPClient:     opts.HTTPClient,
		Timeout:        opts.Timeout,
		RefreshSkew:    opts.RefreshSkew,
		DeviceID:       opts.DeviceID,
	})
	if err != nil {
		return nil, err
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	clk := opts.Clock
	if clk == nil {
		clk = clock.RealClock{}
	}

	return &Provider{
		client:         client,
		email:          NormalizeEmail(opts.Email),
		masterPassword: opts.MasterPassword,
		timeout:        timeout,
		clock:          clk,
		namespaces:     namespaces,
		orgKeys:        make(map[string]*SymmetricKey),
		orgCiphertexts: make(map[string]string),
	}, nil
}

func normalizeAndValidateNamespace(name string, ns NamespaceConfig) (NamespaceConfig, error) {
	out := NamespaceConfig{
		Folder:         strings.TrimSpace(ns.Folder),
		FolderID:       strings.TrimSpace(ns.FolderID),
		OrganizationID: strings.TrimSpace(ns.OrganizationID),
		Collection:     strings.TrimSpace(ns.Collection),
		CollectionID:   strings.TrimSpace(ns.CollectionID),
		Item:           strings.TrimSpace(ns.Item),
		ItemID:         strings.TrimSpace(ns.ItemID),
		Mode:           strings.ToLower(strings.TrimSpace(ns.Mode)),
		Field:          strings.TrimSpace(ns.Field),
	}
	if out.Mode == "" {
		out.Mode = ModeItem
	}
	if out.Folder != "" && out.FolderID != "" {
		return NamespaceConfig{}, fmt.Errorf("namespace %q: folder and folder_id are mutually exclusive", name)
	}
	if out.Collection != "" && out.CollectionID != "" {
		return NamespaceConfig{}, fmt.Errorf("namespace %q: collection and collection_id are mutually exclusive", name)
	}
	if (out.Folder != "" || out.FolderID != "") && (out.Collection != "" || out.CollectionID != "") {
		return NamespaceConfig{}, fmt.Errorf("namespace %q: folder and collection scopes cannot be combined", name)
	}
	if out.Item != "" && out.ItemID != "" {
		return NamespaceConfig{}, fmt.Errorf("namespace %q: item and item_id are mutually exclusive", name)
	}
	hasScope := out.Folder != "" || out.FolderID != "" || out.OrganizationID != "" ||
		out.Collection != "" || out.CollectionID != "" || out.Item != "" || out.ItemID != ""
	if !hasScope {
		return NamespaceConfig{}, fmt.Errorf("namespace %q: requires at least one scope locator", name)
	}
	switch out.Mode {
	case ModeItem:
		if err := validateItemField(out.Field); err != nil {
			return NamespaceConfig{}, fmt.Errorf("namespace %q: %w", name, err)
		}
	case ModeFields:
		if out.Item == "" && out.ItemID == "" {
			return NamespaceConfig{}, fmt.Errorf("namespace %q: mode %q requires item or item_id", name, ModeFields)
		}
		if out.Field != "" {
			return NamespaceConfig{}, fmt.Errorf("namespace %q: field is only valid for mode %q", name, ModeItem)
		}
	default:
		return NamespaceConfig{}, fmt.Errorf("namespace %q: unsupported mode %q", name, ns.Mode)
	}
	return out, nil
}

func validateItemField(raw string) error {
	if raw == "" {
		return nil
	}
	lower := strings.ToLower(raw)
	switch lower {
	case "auto", "password", "username", "notes", "uri", "totp":
		return nil
	}
	if strings.HasPrefix(lower, "field:") {
		if strings.TrimSpace(raw[len("field:"):]) == "" {
			return fmt.Errorf("field: prefix requires a custom field name")
		}
		return nil
	}
	return fmt.Errorf("unsupported item field %q", raw)
}

// Close zeroes in-memory derived symmetric keys held by the provider.
func (p *Provider) Close() error {
	p.keyMu.Lock()
	defer p.keyMu.Unlock()

	if p.userSymKey != nil {
		p.userSymKey.Zero()
		p.userSymKey = nil
	}
	for id, k := range p.orgKeys {
		k.Zero()
		delete(p.orgKeys, id)
	}
	clear(p.orgCiphertexts)
	p.rsaPrivKey = nil
	p.derivedEmail = ""
	p.derivedProtKey = ""
	p.derivedPrivKey = ""
	p.masterPassword = ""
	return nil
}

// ListSecrets returns sorted secret key names (metadata only, never secret values)
// for the configured Broker Namespace.
func (p *Provider) ListSecrets(ctx context.Context, namespace string) ([]string, error) {
	nsCfg, ok := p.namespaces[namespace]
	if !ok {
		return nil, fmt.Errorf("%w: %s", provider.ErrNamespaceNotFound, namespace)
	}

	syncResp, err := p.syncSingleFlight(ctx)
	if err != nil {
		return nil, err
	}
	kr, err := p.resolveKeyRing(ctx, syncResp)
	if err != nil {
		return nil, err
	}
	defer kr.Zero()

	ciphers, err := p.matchScopeCiphers(syncResp, kr, namespace, nsCfg)
	if err != nil {
		return nil, err
	}

	switch nsCfg.Mode {
	case ModeItem:
		seen := make(map[string]struct{}, len(ciphers))
		keys := make([]string, 0, len(ciphers))
		for _, c := range ciphers {
			name, err := p.decryptCipherName(c, kr)
			if err != nil {
				return nil, fmt.Errorf("bitwarden namespace %q: decrypt cipher name: %w", namespace, err)
			}
			if !isUsableKeyName(name) {
				continue
			}
			if _, dup := seen[name]; dup {
				return nil, fmt.Errorf("bitwarden namespace %q: duplicate secret key %q", namespace, name)
			}
			seen[name] = struct{}{}
			keys = append(keys, name)
		}
		slices.Sort(keys)
		return keys, nil

	case ModeFields:
		target, err := selectSingleCipher(ciphers, namespace, nsCfg)
		if err != nil {
			return nil, err
		}
		cKey, cleanup, err := kr.keyForCipher(target)
		if err != nil {
			return nil, fmt.Errorf("bitwarden namespace %q: %w", namespace, err)
		}
		defer cleanup()

		seen := make(map[string]struct{}, len(target.Fields))
		keys := make([]string, 0, len(target.Fields))
		for _, f := range target.Fields {
			if f.Name == nil || *f.Name == "" {
				continue
			}
			name, err := DecryptString(*f.Name, cKey)
			if err != nil {
				return nil, fmt.Errorf("bitwarden namespace %q: decrypt field name: %w", namespace, err)
			}
			if !isUsableKeyName(name) {
				continue
			}
			if _, dup := seen[name]; dup {
				return nil, fmt.Errorf("bitwarden namespace %q: duplicate field key %q", namespace, name)
			}
			seen[name] = struct{}{}
			keys = append(keys, name)
		}
		slices.Sort(keys)
		return keys, nil

	default:
		return nil, fmt.Errorf("bitwarden namespace %q: unsupported mode %q", namespace, nsCfg.Mode)
	}
}

// FetchSecrets fetches and decrypts plaintext values strictly for the requested keys
// within the configured Broker Namespace.
func (p *Provider) FetchSecrets(ctx context.Context, namespace string, keys []string) (map[string]string, error) {
	nsCfg, ok := p.namespaces[namespace]
	if !ok {
		return nil, fmt.Errorf("%w: %s", provider.ErrNamespaceNotFound, namespace)
	}
	if len(keys) == 0 {
		return map[string]string{}, nil
	}

	want := make(map[string]struct{}, len(keys))
	for _, k := range keys {
		want[k] = struct{}{}
	}

	syncResp, err := p.syncSingleFlight(ctx)
	if err != nil {
		return nil, err
	}
	kr, err := p.resolveKeyRing(ctx, syncResp)
	if err != nil {
		return nil, err
	}
	defer kr.Zero()

	ciphers, err := p.matchScopeCiphers(syncResp, kr, namespace, nsCfg)
	if err != nil {
		return nil, err
	}

	switch nsCfg.Mode {
	case ModeItem:
		return p.fetchItemMode(ciphers, kr, namespace, nsCfg, keys, want)
	case ModeFields:
		target, err := selectSingleCipher(ciphers, namespace, nsCfg)
		if err != nil {
			return nil, err
		}
		return p.fetchFieldsMode(target, kr, namespace, keys, want)
	default:
		return nil, fmt.Errorf("bitwarden namespace %q: unsupported mode %q", namespace, nsCfg.Mode)
	}
}

func (p *Provider) fetchItemMode(
	ciphers []SyncCipher,
	kr *keyRing,
	namespace string,
	nsCfg NamespaceConfig,
	keys []string,
	want map[string]struct{},
) (map[string]string, error) {
	matched := make(map[string]SyncCipher, len(keys))
	seen := make(map[string]struct{}, len(ciphers))
	for _, c := range ciphers {
		name, err := p.decryptCipherName(c, kr)
		if err != nil {
			return nil, fmt.Errorf("bitwarden namespace %q: decrypt cipher name: %w", namespace, err)
		}
		if !isUsableKeyName(name) {
			continue
		}
		if _, dup := seen[name]; dup {
			return nil, fmt.Errorf("bitwarden namespace %q: duplicate secret key %q", namespace, name)
		}
		seen[name] = struct{}{}
		if _, needed := want[name]; needed {
			matched[name] = c
		}
	}

	out := make(map[string]string, len(keys))
	for _, k := range keys {
		c, exists := matched[k]
		if !exists {
			clear(out)
			return nil, fmt.Errorf("%w: %s/%s", provider.ErrSecretNotFound, namespace, k)
		}
		val, err := extractCipherValue(c, kr, nsCfg.Field, p.clock)
		if err != nil {
			clear(out)
			return nil, fmt.Errorf("bitwarden namespace %q key %q: %w", namespace, k, err)
		}
		out[k] = val
	}
	return out, nil
}

func (p *Provider) fetchFieldsMode(
	target SyncCipher,
	kr *keyRing,
	namespace string,
	keys []string,
	want map[string]struct{},
) (map[string]string, error) {
	cKey, cleanup, err := kr.keyForCipher(target)
	if err != nil {
		return nil, fmt.Errorf("bitwarden namespace %q: %w", namespace, err)
	}
	defer cleanup()

	matched := make(map[string]*string, len(keys))
	seen := make(map[string]struct{}, len(target.Fields))
	for _, f := range target.Fields {
		if f.Name == nil || *f.Name == "" {
			continue
		}
		name, err := DecryptString(*f.Name, cKey)
		if err != nil {
			return nil, fmt.Errorf("bitwarden namespace %q: decrypt field name: %w", namespace, err)
		}
		if !isUsableKeyName(name) {
			continue
		}
		if _, dup := seen[name]; dup {
			return nil, fmt.Errorf("bitwarden namespace %q: duplicate field key %q", namespace, name)
		}
		seen[name] = struct{}{}
		if _, needed := want[name]; needed {
			matched[name] = f.Value
		}
	}

	out := make(map[string]string, len(keys))
	for _, k := range keys {
		encVal, exists := matched[k]
		if !exists {
			clear(out)
			return nil, fmt.Errorf("%w: %s/%s", provider.ErrSecretNotFound, namespace, k)
		}
		if encVal == nil || *encVal == "" {
			out[k] = ""
			continue
		}
		val, err := DecryptString(*encVal, cKey)
		if err != nil {
			clear(out)
			return nil, fmt.Errorf("bitwarden namespace %q key %q: decrypt field value: %w", namespace, k, err)
		}
		out[k] = val
	}
	return out, nil
}

func extractCipherValue(c SyncCipher, kr *keyRing, fieldSpec string, clk clock.Clock) (string, error) {
	cKey, cleanup, err := kr.keyForCipher(c)
	if err != nil {
		return "", err
	}
	defer cleanup()

	spec := strings.TrimSpace(fieldSpec)
	lower := strings.ToLower(spec)
	if lower == "" || lower == "auto" {
		switch c.Type {
		case CipherTypeSecureNote:
			if c.Notes == nil {
				return "", nil
			}
			return DecryptString(*c.Notes, cKey)
		case CipherTypeLogin:
			if c.Login == nil || c.Login.Password == nil {
				return "", fmt.Errorf("login cipher has no password value")
			}
			return DecryptString(*c.Login.Password, cKey)
		default:
			return "", fmt.Errorf("cipher type %d requires explicit field mapping", c.Type)
		}
	}

	switch lower {
	case "password":
		if c.Login == nil || c.Login.Password == nil {
			return "", fmt.Errorf("cipher has no login password")
		}
		return DecryptString(*c.Login.Password, cKey)
	case "username":
		if c.Login == nil || c.Login.Username == nil {
			return "", fmt.Errorf("cipher has no login username")
		}
		return DecryptString(*c.Login.Username, cKey)
	case "notes":
		if c.Notes == nil {
			return "", nil
		}
		return DecryptString(*c.Notes, cKey)
	case "uri":
		if c.Login == nil || len(c.Login.URIs) == 0 || c.Login.URIs[0].URI == nil {
			return "", fmt.Errorf("cipher has no login uri")
		}
		return DecryptString(*c.Login.URIs[0].URI, cKey)
	case "totp":
		if c.Login == nil || c.Login.TOTP == nil || strings.TrimSpace(*c.Login.TOTP) == "" {
			return "", fmt.Errorf("cipher has no login totp")
		}
		encTOTP, err := DecryptString(*c.Login.TOTP, cKey)
		if err != nil {
			return "", fmt.Errorf("decrypt login totp: %w", err)
		}
		params, err := parseTOTPSecret(encTOTP)
		if err != nil {
			return "", fmt.Errorf("parse login totp: %w", err)
		}
		defer clear(params.secret)
		code, err := generateTOTP(params, clk.Now())
		if err != nil {
			return "", fmt.Errorf("generate login totp: %w", err)
		}
		return code, nil
	}

	if strings.HasPrefix(lower, "field:") {
		targetField := strings.TrimSpace(spec[len("field:"):])
		for _, f := range c.Fields {
			if f.Name == nil || *f.Name == "" {
				continue
			}
			fname, err := DecryptString(*f.Name, cKey)
			if err != nil {
				return "", fmt.Errorf("decrypt custom field name: %w", err)
			}
			if fname == targetField {
				if f.Value == nil || *f.Value == "" {
					return "", nil
				}
				return DecryptString(*f.Value, cKey)
			}
		}
		return "", fmt.Errorf("custom field %q not found on cipher", targetField)
	}

	return "", fmt.Errorf("unsupported item field %q", fieldSpec)
}

func (p *Provider) syncSingleFlight(ctx context.Context) (*SyncResponse, error) {
	p.syncMu.Lock()
	if p.inFlight != nil {
		call := p.inFlight
		p.syncMu.Unlock()
		select {
		case <-call.done:
			return call.resp, call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	call := &syncCall{done: make(chan struct{})}
	p.inFlight = call
	p.syncMu.Unlock()

	go func() {
		syncCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.timeout)
		defer cancel()
		resp, err := p.client.Sync(syncCtx)

		p.syncMu.Lock()
		call.resp = resp
		call.err = err
		p.inFlight = nil
		close(call.done)
		p.syncMu.Unlock()
	}()

	select {
	case <-call.done:
		return call.resp, call.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type keyRing struct {
	userKey *SymmetricKey
	orgKeys map[string]*SymmetricKey
}

func (kr *keyRing) Zero() {
	if kr == nil {
		return
	}
	if kr.userKey != nil {
		kr.userKey.Zero()
		kr.userKey = nil
	}
	for id, k := range kr.orgKeys {
		k.Zero()
		delete(kr.orgKeys, id)
	}
}

func cloneSymmetricKey(k *SymmetricKey) *SymmetricKey {
	if k == nil {
		return nil
	}
	out := &SymmetricKey{}
	if len(k.EncKey) > 0 {
		out.EncKey = append([]byte(nil), k.EncKey...)
	}
	if len(k.MacKey) > 0 {
		out.MacKey = append([]byte(nil), k.MacKey...)
	}
	return out
}

func (kr *keyRing) baseKeyForOrg(orgID string) (*SymmetricKey, error) {
	if orgID == "" {
		return kr.userKey, nil
	}
	k, ok := kr.orgKeys[orgID]
	if !ok {
		return nil, fmt.Errorf("organization key not available for organization %q", orgID)
	}
	return k, nil
}

func (kr *keyRing) keyForCipher(c SyncCipher) (*SymmetricKey, func(), error) {
	orgID := ""
	if c.OrganizationID != nil {
		orgID = *c.OrganizationID
	}
	baseKey, err := kr.baseKeyForOrg(orgID)
	if err != nil {
		return nil, func() {}, err
	}
	if c.Key == nil || *c.Key == "" {
		return baseKey, func() {}, nil
	}
	rawKey, err := DecryptBytes(*c.Key, baseKey)
	if err != nil {
		return nil, func() {}, fmt.Errorf("decrypt per-cipher key: %w", err)
	}
	defer clear(rawKey)
	cipherKey, err := ParseSymmetricKey(rawKey)
	if err != nil {
		return nil, func() {}, fmt.Errorf("parse per-cipher key: %w", err)
	}
	return cipherKey, cipherKey.Zero, nil
}

func (p *Provider) resolveKeyRing(ctx context.Context, syncResp *SyncResponse) (*keyRing, error) {
	_, tokProtKey, tokPrivKey := p.client.TokenMeta()
	email := p.email
	if email == "" {
		email = NormalizeEmail(syncResp.Profile.Email)
	}
	if email == "" {
		return nil, errors.New("bitwarden account email unavailable for key derivation; configure provider.bitwarden.email")
	}

	protKey := syncResp.Profile.Key
	if protKey == "" {
		protKey = tokProtKey
	}
	if protKey == "" {
		return nil, errors.New("bitwarden profile missing protected symmetric key")
	}

	privKeyCT := syncResp.Profile.PrivateKey
	if privKeyCT == "" {
		privKeyCT = tokPrivKey
	}

	p.keyMu.Lock()
	defer p.keyMu.Unlock()

	if p.masterPassword == "" {
		return nil, errors.New("bitwarden provider has been closed")
	}

	needUserKey := p.userSymKey == nil || p.derivedEmail != email || p.derivedProtKey != protKey
	if needUserKey {
		kdf, err := p.client.KDFForEmail(ctx, email)
		if err != nil {
			return nil, fmt.Errorf("resolve bitwarden kdf parameters: %w", err)
		}
		masterKey, err := DeriveMasterKey(p.masterPassword, email, kdf)
		if err != nil {
			return nil, fmt.Errorf("derive bitwarden master key: %w", err)
		}
		stretched, err := StretchMasterKey(masterKey)
		clear(masterKey)
		if err != nil {
			return nil, fmt.Errorf("stretch bitwarden master key: %w", err)
		}
		rawUserKey, err := DecryptBytes(protKey, stretched)
		stretched.Zero()
		if err != nil {
			return nil, fmt.Errorf("decrypt bitwarden user symmetric key (check master_password and email): %w", err)
		}
		userKey, err := ParseSymmetricKey(rawUserKey)
		clear(rawUserKey)
		if err != nil {
			return nil, err
		}

		if p.userSymKey != nil {
			p.userSymKey.Zero()
		}
		p.userSymKey = userKey
		p.derivedEmail = email
		p.derivedProtKey = protKey
		p.rsaPrivKey = nil
		p.derivedPrivKey = ""
		for id, k := range p.orgKeys {
			k.Zero()
			delete(p.orgKeys, id)
		}
		clear(p.orgCiphertexts)
	}

	if privKeyCT != "" && len(syncResp.Profile.Organizations) > 0 {
		if p.rsaPrivKey == nil || p.derivedPrivKey != privKeyCT {
			der, err := DecryptBytes(privKeyCT, p.userSymKey)
			if err != nil {
				return nil, fmt.Errorf("decrypt bitwarden user private key: %w", err)
			}
			priv, err := ParseRSAPrivateKey(der)
			clear(der)
			if err != nil {
				return nil, err
			}
			p.rsaPrivKey = priv
			p.derivedPrivKey = privKeyCT
			for id, k := range p.orgKeys {
				k.Zero()
				delete(p.orgKeys, id)
			}
			clear(p.orgCiphertexts)
		}

		for _, org := range syncResp.Profile.Organizations {
			if org.ID == "" || org.Key == "" {
				continue
			}
			if prevCT, ok := p.orgCiphertexts[org.ID]; ok && prevCT == org.Key && p.orgKeys[org.ID] != nil {
				continue
			}
			rawOrgKey, err := DecryptRSABytes(org.Key, p.rsaPrivKey)
			if err != nil {
				return nil, fmt.Errorf("decrypt organization %q symmetric key: %w", org.ID, err)
			}
			orgSymKey, err := ParseSymmetricKey(rawOrgKey)
			clear(rawOrgKey)
			if err != nil {
				return nil, fmt.Errorf("parse organization %q symmetric key: %w", org.ID, err)
			}
			if old := p.orgKeys[org.ID]; old != nil {
				old.Zero()
			}
			p.orgKeys[org.ID] = orgSymKey
			p.orgCiphertexts[org.ID] = org.Key
		}
	}

	orgCopy := make(map[string]*SymmetricKey, len(p.orgKeys))
	for id, k := range p.orgKeys {
		orgCopy[id] = cloneSymmetricKey(k)
	}
	return &keyRing{
		userKey: cloneSymmetricKey(p.userSymKey),
		orgKeys: orgCopy,
	}, nil
}

func (p *Provider) matchScopeCiphers(
	syncResp *SyncResponse,
	kr *keyRing,
	namespace string,
	nsCfg NamespaceConfig,
) ([]SyncCipher, error) {
	targetFolderID := nsCfg.FolderID
	if nsCfg.Folder != "" {
		var matched []string
		for _, f := range syncResp.Folders {
			name, err := DecryptString(f.Name, kr.userKey)
			if err != nil {
				return nil, fmt.Errorf("bitwarden namespace %q: decrypt folder name: %w", namespace, err)
			}
			if name == nsCfg.Folder {
				matched = append(matched, f.ID)
			}
		}
		if len(matched) == 0 {
			return nil, fmt.Errorf("bitwarden namespace %q: folder %q not found", namespace, nsCfg.Folder)
		}
		if len(matched) > 1 {
			return nil, fmt.Errorf("bitwarden namespace %q: multiple folders named %q; use folder_id", namespace, nsCfg.Folder)
		}
		targetFolderID = matched[0]
	}

	targetCollectionID := nsCfg.CollectionID
	targetOrgID := nsCfg.OrganizationID
	if nsCfg.Collection != "" {
		type colMatch struct {
			id    string
			orgID string
		}
		var matched []colMatch
		for _, col := range syncResp.Collections {
			if targetOrgID != "" && col.OrganizationID != targetOrgID {
				continue
			}
			orgKey, err := kr.baseKeyForOrg(col.OrganizationID)
			if err != nil {
				continue
			}
			name, err := DecryptString(col.Name, orgKey)
			if err != nil {
				return nil, fmt.Errorf("bitwarden namespace %q: decrypt collection name: %w", namespace, err)
			}
			if name == nsCfg.Collection {
				matched = append(matched, colMatch{id: col.ID, orgID: col.OrganizationID})
			}
		}
		if len(matched) == 0 {
			return nil, fmt.Errorf("bitwarden namespace %q: collection %q not found", namespace, nsCfg.Collection)
		}
		if len(matched) > 1 {
			return nil, fmt.Errorf("bitwarden namespace %q: multiple collections named %q; specify organization_id or collection_id", namespace, nsCfg.Collection)
		}
		targetCollectionID = matched[0].id
		if targetOrgID == "" {
			targetOrgID = matched[0].orgID
		}
	}

	filtered := make([]SyncCipher, 0)
	for _, c := range syncResp.Ciphers {
		if c.DeletedDate != nil && strings.TrimSpace(*c.DeletedDate) != "" {
			continue
		}
		if targetFolderID != "" {
			if c.FolderID == nil || *c.FolderID != targetFolderID {
				continue
			}
		}
		if targetOrgID != "" {
			if c.OrganizationID == nil || *c.OrganizationID != targetOrgID {
				continue
			}
		}
		if targetCollectionID != "" {
			if !slices.Contains(c.CollectionIDs, targetCollectionID) {
				continue
			}
		}
		if nsCfg.ItemID != "" && c.ID != nsCfg.ItemID {
			continue
		}
		filtered = append(filtered, c)
	}

	if nsCfg.Item != "" {
		byName := make([]SyncCipher, 0, 1)
		for _, c := range filtered {
			name, err := p.decryptCipherName(c, kr)
			if err != nil {
				return nil, fmt.Errorf("bitwarden namespace %q: decrypt cipher name: %w", namespace, err)
			}
			if name == nsCfg.Item {
				byName = append(byName, c)
			}
		}
		filtered = byName
	}

	return filtered, nil
}

func selectSingleCipher(ciphers []SyncCipher, namespace string, nsCfg NamespaceConfig) (SyncCipher, error) {
	if len(ciphers) == 0 {
		locator := nsCfg.Item
		if locator == "" {
			locator = nsCfg.ItemID
		}
		return SyncCipher{}, fmt.Errorf("bitwarden namespace %q: item %q not found", namespace, locator)
	}
	if len(ciphers) > 1 {
		return SyncCipher{}, fmt.Errorf("bitwarden namespace %q: multiple items matched %q; use item_id", namespace, nsCfg.Item)
	}
	return ciphers[0], nil
}

func (p *Provider) decryptCipherName(c SyncCipher, kr *keyRing) (string, error) {
	cKey, cleanup, err := kr.keyForCipher(c)
	if err != nil {
		return "", err
	}
	defer cleanup()
	return DecryptString(c.Name, cKey)
}

func isUsableKeyName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	return !strings.Contains(name, "/")
}
