package bitwarden_test

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/provider/bitwarden"
)

type handlerRoundTripper struct {
	handler http.Handler
}

func (h handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

type fakeVaultFixture struct {
	email          string
	masterPassword string
	kdf            bitwarden.KDFConfig
	clientID       string
	clientSecret   string
	expectedHash   string

	userSymKey    *bitwarden.SymmetricKey
	protectedKey  string
	rsaPriv       *rsa.PrivateKey
	protectedPriv string
	orgID         string
	orgSymKey     *bitwarden.SymmetricKey
	encryptedOrg  string
}

func newFakeVaultFixture(t *testing.T, kdf bitwarden.KDFConfig) *fakeVaultFixture {
	t.Helper()

	email := "bot@example.com"
	masterPassword := "super-strong-master-password-!"

	masterKey, err := bitwarden.DeriveMasterKey(masterPassword, email, kdf)
	if err != nil {
		t.Fatalf("DeriveMasterKey: %v", err)
	}
	defer clear(masterKey)

	pwHash, err := bitwarden.HashMasterPassword(masterKey, masterPassword)
	if err != nil {
		t.Fatalf("HashMasterPassword: %v", err)
	}
	stretched, err := bitwarden.StretchMasterKey(masterKey)
	if err != nil {
		t.Fatalf("StretchMasterKey: %v", err)
	}
	defer stretched.Zero()

	rawUserKey := make([]byte, 64)
	if _, err := rand.Read(rawUserKey); err != nil {
		t.Fatalf("rand.Read user key: %v", err)
	}
	userSymKey, err := bitwarden.ParseSymmetricKey(rawUserKey)
	if err != nil {
		t.Fatalf("ParseSymmetricKey user: %v", err)
	}
	protectedKey, err := bitwarden.EncryptBytes(rawUserKey, stretched, bitwarden.EncTypeAesCbc256HmacSha256B64)
	if err != nil {
		t.Fatalf("encrypt user key: %v", err)
	}

	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(rsaPriv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	protectedPriv, err := bitwarden.EncryptBytes(pkcs8, userSymKey, bitwarden.EncTypeAesCbc256HmacSha256B64)
	if err != nil {
		t.Fatalf("encrypt private key: %v", err)
	}

	rawOrgKey := make([]byte, 64)
	if _, err := rand.Read(rawOrgKey); err != nil {
		t.Fatalf("rand.Read org key: %v", err)
	}
	orgSymKey, err := bitwarden.ParseSymmetricKey(rawOrgKey)
	if err != nil {
		t.Fatalf("ParseSymmetricKey org: %v", err)
	}
	encryptedOrg, err := bitwarden.EncryptRSABytes(rawOrgKey, &rsaPriv.PublicKey, bitwarden.EncTypeRsa2048OaepSha1B64)
	if err != nil {
		t.Fatalf("encrypt org key: %v", err)
	}

	return &fakeVaultFixture{
		email:          email,
		masterPassword: masterPassword,
		kdf:            kdf,
		clientID:       "user.11111111-2222-3333-4444-555555555555",
		clientSecret:   "bw-personal-api-secret-xyz",
		expectedHash:   pwHash,
		userSymKey:     userSymKey,
		protectedKey:   protectedKey,
		rsaPriv:        rsaPriv,
		protectedPriv:  protectedPriv,
		orgID:          "org-prod-001",
		orgSymKey:      orgSymKey,
		encryptedOrg:   encryptedOrg,
	}
}

func mustEnc(t *testing.T, pt string, key *bitwarden.SymmetricKey) string {
	t.Helper()
	ct, err := bitwarden.EncryptBytes([]byte(pt), key, bitwarden.EncTypeAesCbc256HmacSha256B64)
	if err != nil {
		t.Fatalf("EncryptBytes(%q): %v", pt, err)
	}
	return ct
}

func strPtr(s string) *string { return &s }

func (f *fakeVaultFixture) buildSyncPayload(t *testing.T) bitwarden.SyncResponse {
	t.Helper()

	// Generate a per-cipher symmetric key for one organization cipher to verify modern Bitwarden cipher keys.
	rawCipherKey := make([]byte, 64)
	if _, err := rand.Read(rawCipherKey); err != nil {
		t.Fatalf("rand.Read cipher key: %v", err)
	}
	cipherSymKey, err := bitwarden.ParseSymmetricKey(rawCipherKey)
	if err != nil {
		t.Fatalf("ParseSymmetricKey cipher: %v", err)
	}
	encCipherKey, err := bitwarden.EncryptBytes(rawCipherKey, f.orgSymKey, bitwarden.EncTypeAesCbc256HmacSha256B64)
	if err != nil {
		t.Fatalf("encrypt per-cipher key: %v", err)
	}

	return bitwarden.SyncResponse{
		Profile: bitwarden.SyncProfile{
			ID:         "user-001",
			Email:      f.email,
			Key:        f.protectedKey,
			PrivateKey: f.protectedPriv,
			Organizations: []bitwarden.SyncOrganization{
				{
					ID:      f.orgID,
					Name:    "Acme Ops",
					Key:     f.encryptedOrg,
					Enabled: true,
					Status:  2,
				},
			},
		},
		Folders: []bitwarden.SyncFolder{
			{ID: "folder-dev", Name: mustEnc(t, "dev", f.userSymKey)},
			{ID: "folder-app", Name: mustEnc(t, "app-config", f.userSymKey)},
		},
		Collections: []bitwarden.SyncCollection{
			{
				ID:             "col-billing",
				OrganizationID: f.orgID,
				Name:           mustEnc(t, "prod-billing", f.orgSymKey),
				ReadOnly:       true,
			},
		},
		Ciphers: []bitwarden.SyncCipher{
			// Dev folder: Login item
			{
				ID:       "cipher-db",
				Type:     bitwarden.CipherTypeLogin,
				FolderID: strPtr("folder-dev"),
				Name:     mustEnc(t, "DB_PASSWORD", f.userSymKey),
				Notes:    strPtr(mustEnc(t, "primary db note", f.userSymKey)),
				Login: &bitwarden.SyncCipherLogin{
					Username: strPtr(mustEnc(t, "db_admin", f.userSymKey)),
					Password: strPtr(mustEnc(t, "pg_secret_123", f.userSymKey)),
					URIs: []bitwarden.SyncCipherURI{
						{URI: strPtr(mustEnc(t, "postgres://db.internal:5432", f.userSymKey))},
					},
				},
				Fields: []bitwarden.SyncCipherField{
					{
						Name:  strPtr(mustEnc(t, "API_TOKEN", f.userSymKey)),
						Value: strPtr(mustEnc(t, "tok_custom_999", f.userSymKey)),
					},
				},
			},
			// Dev folder: Secure Note
			{
				ID:       "cipher-redis",
				Type:     bitwarden.CipherTypeSecureNote,
				FolderID: strPtr("folder-dev"),
				Name:     mustEnc(t, "REDIS_URL", f.userSymKey),
				Notes:    strPtr(mustEnc(t, "redis://:secret@redis:6379/0", f.userSymKey)),
			},
			// Dev folder: Soft-deleted item (must be ignored)
			{
				ID:          "cipher-deleted",
				Type:        bitwarden.CipherTypeSecureNote,
				FolderID:    strPtr("folder-dev"),
				Name:        mustEnc(t, "DELETED_SECRET", f.userSymKey),
				Notes:       strPtr(mustEnc(t, "should-never-appear", f.userSymKey)),
				DeletedDate: strPtr("2026-12-01T00:00:00Z"),
			},
			// Dev folder: Unusable key name containing slash (must be skipped)
			{
				ID:       "cipher-slash",
				Type:     bitwarden.CipherTypeSecureNote,
				FolderID: strPtr("folder-dev"),
				Name:     mustEnc(t, "BAD/KEY", f.userSymKey),
				Notes:    strPtr(mustEnc(t, "ignored", f.userSymKey)),
			},
			// Org collection item encrypted with per-cipher key
			{
				ID:             "cipher-stripe",
				Type:           bitwarden.CipherTypeSecureNote,
				OrganizationID: strPtr(f.orgID),
				CollectionIDs:  []string{"col-billing"},
				Key:            strPtr(encCipherKey),
				Name:           mustEnc(t, "STRIPE_API_KEY", cipherSymKey),
				Notes:          strPtr(mustEnc(t, "sk_live_org_cipherkey_456", cipherSymKey)),
			},
			// Single item with multiple custom fields (fields mode)
			{
				ID:       "cipher-app-env",
				Type:     bitwarden.CipherTypeSecureNote,
				FolderID: strPtr("folder-app"),
				Name:     mustEnc(t, "backend-env", f.userSymKey),
				Fields: []bitwarden.SyncCipherField{
					{
						Name:  strPtr(mustEnc(t, "JWT_SECRET", f.userSymKey)),
						Value: strPtr(mustEnc(t, "jwt_super_secret", f.userSymKey)),
					},
					{
						Name:  strPtr(mustEnc(t, "SENTRY_DSN", f.userSymKey)),
						Value: strPtr(mustEnc(t, "https://pub@sentry.internal/1", f.userSymKey)),
					},
					{
						Name:  strPtr(mustEnc(t, "SKIP/SLASH", f.userSymKey)),
						Value: strPtr(mustEnc(t, "nope", f.userSymKey)),
					},
				},
			},
		},
	}
}

func TestResolveEndpoints(t *testing.T) {
	cases := []struct {
		name         string
		base         string
		idOverride   string
		apiOverride  string
		wantIdentity string
		wantAPI      string
		wantErr      bool
	}{
		{
			name:         "bitwarden cloud US vault",
			base:         "https://vault.bitwarden.com/",
			wantIdentity: "https://identity.bitwarden.com",
			wantAPI:      "https://api.bitwarden.com",
		},
		{
			name:         "bitwarden cloud EU",
			base:         "https://vault.bitwarden.eu",
			wantIdentity: "https://identity.bitwarden.eu",
			wantAPI:      "https://api.bitwarden.eu",
		},
		{
			name:         "self-hosted vaultwarden or nodewarden",
			base:         "https://vw.internal.example/",
			wantIdentity: "https://vw.internal.example/identity",
			wantAPI:      "https://vw.internal.example/api",
		},
		{
			name:         "explicit identity and api without base_url",
			idOverride:   "https://id.custom.example/",
			apiOverride:  "https://api.custom.example/",
			wantIdentity: "https://id.custom.example",
			wantAPI:      "https://api.custom.example",
		},
		{
			name:    "missing base and api",
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotID, gotAPI, err := bitwarden.ResolveEndpoints(tc.base, tc.idOverride, tc.apiOverride)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if gotID != tc.wantIdentity || gotAPI != tc.wantAPI {
				t.Fatalf("got (%q, %q), want (%q, %q)", gotID, gotAPI, tc.wantIdentity, tc.wantAPI)
			}
		})
	}
}

func TestBitwardenProviderAPIKeyFolderCollectionFieldsAndPreloginFallback(t *testing.T) {
	fx := newFakeVaultFixture(t, bitwarden.KDFConfig{
		Type:       bitwarden.KDFPBKDF2SHA256,
		Iterations: 5000,
	})
	syncPayload := fx.buildSyncPayload(t)

	var (
		tokenCalls    atomic.Int32
		preloginCalls atomic.Int32
		syncCalls     atomic.Int32
	)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("User-Agent"), "Goatwarden/") {
			http.Error(w, "missing user-agent", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/identity/connect/token":
			tokenCalls.Add(1)
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			if r.FormValue("grant_type") != "client_credentials" ||
				r.FormValue("scope") != "api" ||
				r.FormValue("client_id") != fx.clientID ||
				r.FormValue("client_secret") != fx.clientSecret ||
				r.FormValue("deviceType") == "" ||
				r.FormValue("deviceIdentifier") == "" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			// Deliberately omit Kdf/Key here to test fallback to /identity/accounts/prelogin
			// + profile.email/profile.key from /api/sync (NodeWarden / minimal server behavior).
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"tok-1","expires_in":3600,"token_type":"Bearer"}`))
		case "/identity/accounts/prelogin":
			preloginCalls.Add(1)
			var req struct {
				Email string `json:"email"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Email != fx.email {
				http.Error(w, "bad prelogin", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"kdf":           fx.kdf.Type,
				"kdfIterations": fx.kdf.Iterations,
			})
		case "/api/sync":
			syncCalls.Add(1)
			if r.Header.Get("Authorization") != "Bearer tok-1" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(syncPayload)
		default:
			http.NotFound(w, r)
		}
	})

	p, err := bitwarden.New(bitwarden.Options{
		BaseURL:        "https://vaultwarden.internal",
		AuthMode:       bitwarden.AuthModeAPIKey,
		ClientID:       fx.clientID,
		ClientSecret:   fx.clientSecret,
		MasterPassword: fx.masterPassword,
		// Deliberately leave Email empty to verify auto-discovery from profile.email!
		Namespaces: map[string]bitwarden.NamespaceConfig{
			"dev":          {Folder: "dev", Mode: bitwarden.ModeItem},
			"dev/user":     {FolderID: "folder-dev", Mode: bitwarden.ModeItem, Field: "username"},
			"dev/custom":   {FolderID: "folder-dev", Mode: bitwarden.ModeItem, Field: "field:API_TOKEN"},
			"dev/mixed":    {FolderID: "folder-dev", Mode: bitwarden.ModeItem, Field: " \tFiElD: API_TOKEN \n"},
			"dev/lower":    {FolderID: "folder-dev", Mode: bitwarden.ModeItem, Field: "field:api_token"},
			"dev/password": {FolderID: "folder-dev", Mode: bitwarden.ModeItem, Field: " \tPaSsWoRd\n"},
			"prod/billing": {OrganizationID: fx.orgID, Collection: "prod-billing", Mode: bitwarden.ModeItem},
			"app/env":      {Folder: "app-config", Item: "backend-env", Mode: bitwarden.ModeFields},
		},
		HTTPClient: &http.Client{Transport: handlerRoundTripper{handler: handler}},
		Clock:      clock.NewFake(time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatalf("bitwarden.New: %v", err)
	}
	defer func() { _ = p.Close() }()

	ctx := context.Background()

	// 1. Folder item listing (skips deleted & slash keys).
	devKeys, err := p.ListSecrets(ctx, "dev")
	if err != nil {
		t.Fatalf("ListSecrets(dev): %v", err)
	}
	if !slices.Equal(devKeys, []string{"DB_PASSWORD", "REDIS_URL"}) {
		t.Fatalf("dev keys = %v, want [DB_PASSWORD REDIS_URL]", devKeys)
	}

	// 2. Folder item fetch (auto extracts login.password & secure note notes).
	devVals, err := p.FetchSecrets(ctx, "dev", []string{"DB_PASSWORD", "REDIS_URL"})
	if err != nil {
		t.Fatalf("FetchSecrets(dev): %v", err)
	}
	if devVals["DB_PASSWORD"] != "pg_secret_123" || devVals["REDIS_URL"] != "redis://:secret@redis:6379/0" {
		t.Fatalf("unexpected dev values: %v", devVals)
	}

	// 3. Explicit field extraction (username & custom field).
	userVals, err := p.FetchSecrets(ctx, "dev/user", []string{"DB_PASSWORD"})
	if err != nil || userVals["DB_PASSWORD"] != "db_admin" {
		t.Fatalf("dev/user fetch = %v, err=%v", userVals, err)
	}
	customVals, err := p.FetchSecrets(ctx, "dev/custom", []string{"DB_PASSWORD"})
	if err != nil || customVals["DB_PASSWORD"] != "tok_custom_999" {
		t.Fatalf("dev/custom fetch = %v, err=%v", customVals, err)
	}
	mixedVals, err := p.FetchSecrets(ctx, "dev/mixed", []string{"DB_PASSWORD"})
	if err != nil || len(mixedVals) != 1 || mixedVals["DB_PASSWORD"] != "tok_custom_999" {
		t.Fatalf("dev/mixed fetch = %v, err=%v", mixedVals, err)
	}
	if _, err := p.FetchSecrets(ctx, "dev/lower", []string{"DB_PASSWORD"}); err == nil || err.Error() != `bitwarden namespace "dev/lower" key "DB_PASSWORD": custom field "api_token" not found on cipher` {
		t.Fatalf("expected case sensitive custom field lookup, got %v", err)
	}
	passwordVals, err := p.FetchSecrets(ctx, "dev/password", []string{"DB_PASSWORD"})
	if err != nil || len(passwordVals) != 1 || passwordVals["DB_PASSWORD"] != "pg_secret_123" {
		t.Fatalf("dev/password fetch = %v, err=%v", passwordVals, err)
	}

	// 4. Organization Collection with RSA-OAEP org key + per-cipher key.
	billingKeys, err := p.ListSecrets(ctx, "prod/billing")
	if err != nil || !slices.Equal(billingKeys, []string{"STRIPE_API_KEY"}) {
		t.Fatalf("prod/billing keys = %v, err=%v", billingKeys, err)
	}
	billingVals, err := p.FetchSecrets(ctx, "prod/billing", []string{"STRIPE_API_KEY"})
	if err != nil || billingVals["STRIPE_API_KEY"] != "sk_live_org_cipherkey_456" {
		t.Fatalf("prod/billing vals = %v, err=%v", billingVals, err)
	}

	// 5. Fields mode (single item -> multiple custom fields).
	appKeys, err := p.ListSecrets(ctx, "app/env")
	if err != nil || !slices.Equal(appKeys, []string{"JWT_SECRET", "SENTRY_DSN"}) {
		t.Fatalf("app/env keys = %v, err=%v", appKeys, err)
	}
	appVals, err := p.FetchSecrets(ctx, "app/env", []string{"JWT_SECRET"})
	if err != nil || len(appVals) != 1 || appVals["JWT_SECRET"] != "jwt_super_secret" {
		t.Fatalf("app/env vals = %v, err=%v", appVals, err)
	}

	// 6. Sentinel errors.
	if _, err := p.ListSecrets(ctx, "does-not-exist"); !errors.Is(err, provider.ErrNamespaceNotFound) {
		t.Fatalf("expected ErrNamespaceNotFound, got %v", err)
	}
	if _, err := p.FetchSecrets(ctx, "dev", []string{"MISSING_KEY"}); !errors.Is(err, provider.ErrSecretNotFound) {
		t.Fatalf("expected ErrSecretNotFound, got %v", err)
	}
	if _, err := p.FetchSecrets(ctx, "app/env", []string{"MISSING_FIELD"}); !errors.Is(err, provider.ErrSecretNotFound) {
		t.Fatalf("expected ErrSecretNotFound in fields mode, got %v", err)
	}

	if tokenCalls.Load() != 1 {
		t.Fatalf("expected 1 cached token call, got %d", tokenCalls.Load())
	}
	if preloginCalls.Load() != 1 {
		t.Fatalf("expected 1 cached prelogin fallback call, got %d", preloginCalls.Load())
	}
	if syncCalls.Load() == 0 {
		t.Fatal("expected sync calls to be made")
	}

	// 7. Close zeroes keys and rejects subsequent operations.
	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := p.FetchSecrets(ctx, "dev", []string{"DB_PASSWORD"}); err == nil {
		t.Fatal("expected error after Close")
	}
}

func TestBitwardenProviderPasswordAuthArgon2idTokenRefreshAnd401Retry(t *testing.T) {
	fx := newFakeVaultFixture(t, bitwarden.KDFConfig{
		Type:        bitwarden.KDFArgon2id,
		Iterations:  2,
		Memory:      16,
		Parallelism: 2,
	})
	syncPayload := fx.buildSyncPayload(t)

	var (
		mu             sync.Mutex
		tokenSeq       int
		activeToken    string
		rejectNextSync bool
	)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/identity/accounts/prelogin":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"kdf":            fx.kdf.Type,
				"kdfIterations":  fx.kdf.Iterations,
				"kdfMemory":      fx.kdf.Memory,
				"kdfParallelism": fx.kdf.Parallelism,
			})
		case "/identity/connect/token":
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			wantAuthEmail := base64.RawURLEncoding.EncodeToString([]byte(fx.email))
			if r.Header.Get("Auth-Email") != wantAuthEmail {
				http.Error(w, "missing Auth-Email", http.StatusBadRequest)
				return
			}
			if r.FormValue("grant_type") != "password" ||
				r.FormValue("username") != fx.email ||
				r.FormValue("password") != fx.expectedHash {
				http.Error(w, "invalid credentials", http.StatusUnauthorized)
				return
			}
			mu.Lock()
			tokenSeq++
			activeToken = "pw-tok-" + string(rune('0'+tokenSeq))
			tok := activeToken
			mu.Unlock()

			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":   tok,
				"expires_in":     120,
				"token_type":     "Bearer",
				"Key":            fx.protectedKey,
				"PrivateKey":     fx.protectedPriv,
				"Kdf":            fx.kdf.Type,
				"KdfIterations":  fx.kdf.Iterations,
				"KdfMemory":      fx.kdf.Memory,
				"KdfParallelism": fx.kdf.Parallelism,
			})
		case "/api/sync":
			mu.Lock()
			tok := activeToken
			force401 := rejectNextSync
			rejectNextSync = false
			mu.Unlock()

			if force401 || r.Header.Get("Authorization") != "Bearer "+tok {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(syncPayload)
		default:
			http.NotFound(w, r)
		}
	})

	fakeClk := clock.NewFake(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	p, err := bitwarden.New(bitwarden.Options{
		BaseURL:        "https://nodewarden.workers.dev",
		AuthMode:       bitwarden.AuthModePassword,
		Email:          fx.email,
		MasterPassword: fx.masterPassword,
		Namespaces: map[string]bitwarden.NamespaceConfig{
			"dev": {FolderID: "folder-dev", Mode: bitwarden.ModeItem},
		},
		HTTPClient:  &http.Client{Transport: handlerRoundTripper{handler: handler}},
		Clock:       fakeClk,
		RefreshSkew: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("bitwarden.New: %v", err)
	}
	defer func() { _ = p.Close() }()

	ctx := context.Background()
	vals, err := p.FetchSecrets(ctx, "dev", []string{"REDIS_URL"})
	if err != nil || vals["REDIS_URL"] != "redis://:secret@redis:6379/0" {
		t.Fatalf("initial Argon2id password fetch failed: vals=%v err=%v", vals, err)
	}

	// Advance past proactive refresh threshold (120s - 30s = 90s).
	fakeClk.Advance(95 * time.Second)
	vals, err = p.FetchSecrets(ctx, "dev", []string{"DB_PASSWORD"})
	if err != nil || vals["DB_PASSWORD"] != "pg_secret_123" {
		t.Fatalf("proactive refresh fetch failed: vals=%v err=%v", vals, err)
	}
	mu.Lock()
	seqAfterProactive := tokenSeq
	rejectNextSync = true
	mu.Unlock()
	if seqAfterProactive != 2 {
		t.Fatalf("expected proactive token refresh (tokenSeq=2), got %d", seqAfterProactive)
	}

	// Force 401 on /api/sync and confirm automatic single refresh retry.
	vals, err = p.FetchSecrets(ctx, "dev", []string{"REDIS_URL"})
	if err != nil || vals["REDIS_URL"] != "redis://:secret@redis:6379/0" {
		t.Fatalf("401 retry fetch failed: vals=%v err=%v", vals, err)
	}
	mu.Lock()
	seqAfter401 := tokenSeq
	mu.Unlock()
	if seqAfter401 != 3 {
		t.Fatalf("expected 401 retry token refresh (tokenSeq=3), got %d", seqAfter401)
	}
}

func TestBitwardenProviderSingleFlightSyncAndDuplicateKeyFailClosed(t *testing.T) {
	fx := newFakeVaultFixture(t, bitwarden.KDFConfig{
		Type:       bitwarden.KDFPBKDF2SHA256,
		Iterations: 5000,
	})
	syncPayload := fx.buildSyncPayload(t)

	// Add a folder containing two items with the exact same name to verify fail-closed duplicate detection.
	syncPayload.Folders = append(syncPayload.Folders, bitwarden.SyncFolder{
		ID:   "folder-dup",
		Name: mustEnc(t, "dup", fx.userSymKey),
	})
	syncPayload.Ciphers = append(syncPayload.Ciphers,
		bitwarden.SyncCipher{
			ID:       "dup-1",
			Type:     bitwarden.CipherTypeSecureNote,
			FolderID: strPtr("folder-dup"),
			Name:     mustEnc(t, "SAME_KEY", fx.userSymKey),
			Notes:    strPtr(mustEnc(t, "val-1", fx.userSymKey)),
		},
		bitwarden.SyncCipher{
			ID:       "dup-2",
			Type:     bitwarden.CipherTypeSecureNote,
			FolderID: strPtr("folder-dup"),
			Name:     mustEnc(t, "SAME_KEY", fx.userSymKey),
			Notes:    strPtr(mustEnc(t, "val-2", fx.userSymKey)),
		},
	)

	var syncCount atomic.Int32
	gate := make(chan struct{})
	syncStarted := make(chan struct{}, 1)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/identity/connect/token":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "sf-tok",
				"expires_in":    3600,
				"Key":           fx.protectedKey,
				"Kdf":           fx.kdf.Type,
				"KdfIterations": fx.kdf.Iterations,
			})
		case "/api/sync":
			n := syncCount.Add(1)
			if n == 1 {
				select {
				case syncStarted <- struct{}{}:
				default:
				}
				<-gate
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(syncPayload)
		default:
			http.NotFound(w, r)
		}
	})

	p, err := bitwarden.New(bitwarden.Options{
		BaseURL:        "https://vw.local",
		AuthMode:       bitwarden.AuthModeAPIKey,
		ClientID:       fx.clientID,
		ClientSecret:   fx.clientSecret,
		Email:          fx.email,
		MasterPassword: fx.masterPassword,
		Namespaces: map[string]bitwarden.NamespaceConfig{
			"dev": {FolderID: "folder-dev", Mode: bitwarden.ModeItem},
			"dup": {FolderID: "folder-dup", Mode: bitwarden.ModeItem},
		},
		HTTPClient: &http.Client{Transport: handlerRoundTripper{handler: handler}},
	})
	if err != nil {
		t.Fatalf("bitwarden.New: %v", err)
	}
	defer func() { _ = p.Close() }()

	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			vals, err := p.FetchSecrets(context.Background(), "dev", []string{"DB_PASSWORD"})
			if err != nil {
				errs <- err
				return
			}
			if vals["DB_PASSWORD"] != "pg_secret_123" {
				errs <- errors.New("unexpected secret value")
			}
		}()
	}

	<-syncStarted
	time.Sleep(25 * time.Millisecond)
	close(gate)
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatalf("concurrent FetchSecrets error: %v", err)
	}
	if got := syncCount.Load(); got != 1 {
		t.Fatalf("expected single-flight to coalesce %d concurrent syncs into 1, got %d", workers, got)
	}

	if _, err := p.ListSecrets(context.Background(), "dup"); err == nil || !strings.Contains(err.Error(), "duplicate secret key") {
		t.Fatalf("expected duplicate secret key error in ListSecrets, got %v", err)
	}
	if _, err := p.FetchSecrets(context.Background(), "dup", []string{"SAME_KEY"}); err == nil || !strings.Contains(err.Error(), "duplicate secret key") {
		t.Fatalf("expected duplicate secret key error in FetchSecrets, got %v", err)
	}
}

// independentRFC6238 recomputes a TOTP code entirely within the test (separate
// implementation from the production generator) so the integration assertion is
// not circular.
func independentRFC6238(t *testing.T, seedB32 string, now time.Time, period int64, digits int, algo crypto.Hash) string {
	t.Helper()
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(seedB32)
	if err != nil {
		t.Fatalf("decode base32 seed: %v", err)
	}
	var newHash func() hash.Hash
	switch algo {
	case crypto.SHA1:
		newHash = sha1.New
	default:
		t.Fatalf("test helper only covers SHA1 in this case")
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(now.Unix())/uint64(period))
	mac := hmac.New(newHash, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := int(sum[len(sum)-1] & 0x0f)
	value := (int(sum[off]&0x7f) << 24) | (int(sum[off+1]&0xff) << 16) |
		(int(sum[off+2]&0xff) << 8) | (int(sum[off+3]) & 0xff)
	mod := 1
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, value%mod)
}

func TestFetchSecretsTOTPField(t *testing.T) {
	fx := newFakeVaultFixture(t, bitwarden.KDFConfig{Type: bitwarden.KDFPBKDF2SHA256, Iterations: 100000})
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	const seed = "JBSWY3DPEHPK3PXP"
	totpURI := "otpauth://totp/Acme:login?secret=" + seed + "&issuer=Acme&algorithm=SHA1&digits=6&period=30"

	syncPayload := bitwarden.SyncResponse{
		Profile: bitwarden.SyncProfile{
			ID:    "user-001",
			Email: fx.email,
			Key:   fx.protectedKey,
		},
		Folders: []bitwarden.SyncFolder{
			{ID: "folder-dev", Name: mustEnc(t, "dev", fx.userSymKey)},
		},
		Ciphers: []bitwarden.SyncCipher{
			{
				ID:       "cipher-otp",
				Type:     bitwarden.CipherTypeLogin,
				FolderID: strPtr("folder-dev"),
				Name:     mustEnc(t, "OTP_LOGIN", fx.userSymKey),
				Login: &bitwarden.SyncCipherLogin{
					Password: strPtr(mustEnc(t, "pw", fx.userSymKey)),
					TOTP:     strPtr(mustEnc(t, totpURI, fx.userSymKey)),
				},
			},
			{
				ID:       "cipher-plain",
				Type:     bitwarden.CipherTypeLogin,
				FolderID: strPtr("folder-dev"),
				Name:     mustEnc(t, "PLAIN_LOGIN", fx.userSymKey),
				Login: &bitwarden.SyncCipherLogin{
					Password: strPtr(mustEnc(t, "pw2", fx.userSymKey)),
				},
			},
		},
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/identity/connect/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"tok-1","expires_in":3600,"token_type":"Bearer"}`))
		case "/identity/accounts/prelogin":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"kdf": fx.kdf.Type, "kdfIterations": fx.kdf.Iterations})
		case "/api/sync":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(syncPayload)
		default:
			http.NotFound(w, r)
		}
	})

	p, err := bitwarden.New(bitwarden.Options{
		BaseURL:        "https://vaultwarden.internal",
		AuthMode:       bitwarden.AuthModeAPIKey,
		ClientID:       fx.clientID,
		ClientSecret:   fx.clientSecret,
		MasterPassword: fx.masterPassword,
		Namespaces: map[string]bitwarden.NamespaceConfig{
			"otp": {FolderID: "folder-dev", Mode: bitwarden.ModeItem, Field: "totp"},
		},
		HTTPClient: &http.Client{Transport: handlerRoundTripper{handler: handler}},
		Clock:      clock.NewFake(now),
	})
	if err != nil {
		t.Fatalf("bitwarden.New: %v", err)
	}
	defer func() { _ = p.Close() }()

	ctx := context.Background()

	keys, err := p.ListSecrets(ctx, "otp")
	if err != nil {
		t.Fatalf("ListSecrets: %v", err)
	}
	if !slices.Equal(keys, []string{"OTP_LOGIN", "PLAIN_LOGIN"}) {
		t.Fatalf("listed keys = %v", keys)
	}

	want := independentRFC6238(t, seed, now, 30, 6, crypto.SHA1)
	vals, err := p.FetchSecrets(ctx, "otp", []string{"OTP_LOGIN"})
	if err != nil {
		t.Fatalf("FetchSecrets totp: %v", err)
	}
	if got := vals["OTP_LOGIN"]; got != want {
		t.Fatalf("totp code = %q, want independently computed %q", got, want)
	}

	// A login cipher without an authenticator key must fail loudly, not return empty.
	if _, err := p.FetchSecrets(ctx, "otp", []string{"PLAIN_LOGIN"}); err == nil || !strings.Contains(err.Error(), "totp") {
		t.Fatalf("expected no-totp error, got %v", err)
	}
}
