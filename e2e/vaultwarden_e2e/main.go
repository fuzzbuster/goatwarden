package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/goatwarden/goatwarden/internal/provider/bitwarden"
	"github.com/google/uuid"
)

type bootstrapMeta struct {
	ClientID       string `json:"client_id"`
	ClientSecret   string `json:"client_secret"`
	MasterPassword string `json:"master_password"`
	Email          string `json:"email"`
	OrgID          string `json:"org_id"`
	ArgonEmail     string `json:"argon_email"`
	ArgonPassword  string `json:"argon_password"`
	ArgonSecret    string `json:"argon_secret"`
}

const (
	secretDBPassword  = "pg_live_vaultwarden_secret_!@#456"
	secretDBUser      = "pg_admin_e2e"
	secretCustomToken = "vw_custom_field_token_999"
	secretRedisURL    = "redis://:vw_redis_pass_789@redis:6379/0"
	secretDeleted     = "vw_deleted_must_not_appear_000"
	secretJWTSecret   = "vw_jwt_field_secret_abc123"
	secretSentryDSN   = "https://pub@sentry.e2e.internal/42"
	secretStripeKey   = "sk_live_vw_org_cipherkey_xyz987"
	secretArgonVal    = "argon2id_live_vaultwarden_val_42"
	secretTOTPSeed    = "JBSWY3DPEHPK3PXP"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "usage: %s <bootstrap|verify>\n", os.Args[0])
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "bootstrap":
		err = runBootstrap()
	case "verify":
		err = runVerify()
	default:
		err = fmt.Errorf("unknown subcommand %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "[e2e-vw] ERROR: %v\n", err)
		os.Exit(1)
	}
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func mustEnv(key string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		panic("missing required env var: " + key)
	}
	return v
}

type vwAccount struct {
	email          string
	masterPassword string
	kdf            bitwarden.KDFConfig
	passwordHash   string
	userSymKey     *bitwarden.SymmetricKey
	protectedKey   string
	rsaPriv        *rsa.PrivateKey
	pubKeyB64      string
	protectedPriv  string
	accessToken    string
	userID         string
}

func createVaultwardenAccount(baseURL, email, masterPassword string, kdf bitwarden.KDFConfig) (*vwAccount, error) {
	masterKey, err := bitwarden.DeriveMasterKey(masterPassword, email, kdf)
	if err != nil {
		return nil, fmt.Errorf("derive master key: %w", err)
	}
	defer clear(masterKey)

	pwHash, err := bitwarden.HashMasterPassword(masterKey, masterPassword)
	if err != nil {
		return nil, fmt.Errorf("hash master password: %w", err)
	}
	stretched, err := bitwarden.StretchMasterKey(masterKey)
	if err != nil {
		return nil, fmt.Errorf("stretch master key: %w", err)
	}
	defer stretched.Zero()

	rawUserKey := make([]byte, 64)
	if _, err := rand.Read(rawUserKey); err != nil {
		return nil, err
	}
	userSymKey, err := bitwarden.ParseSymmetricKey(rawUserKey)
	if err != nil {
		return nil, err
	}
	protectedKey, err := bitwarden.EncryptBytes(rawUserKey, stretched, bitwarden.EncTypeAesCbc256HmacSha256B64)
	if err != nil {
		return nil, err
	}

	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&rsaPriv.PublicKey)
	if err != nil {
		return nil, err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(rsaPriv)
	if err != nil {
		return nil, err
	}
	protectedPriv, err := bitwarden.EncryptBytes(privDER, userSymKey, bitwarden.EncTypeAesCbc256HmacSha256B64)
	if err != nil {
		return nil, err
	}

	acc := &vwAccount{
		email:          email,
		masterPassword: masterPassword,
		kdf:            kdf,
		passwordHash:   pwHash,
		userSymKey:     userSymKey,
		protectedKey:   protectedKey,
		rsaPriv:        rsaPriv,
		pubKeyB64:      base64.StdEncoding.EncodeToString(pubDER),
		protectedPriv:  protectedPriv,
	}

	if err := registerAccount(baseURL, acc); err != nil {
		return nil, err
	}
	if err := loginPasswordAccount(baseURL, acc); err != nil {
		return nil, err
	}
	return acc, nil
}

func registerAccount(baseURL string, acc *vwAccount) error {
	// Modern Vaultwarden (1.32+) two-step registration:
	// 1. POST /identity/accounts/register/send-verification-email -> returns token string when SIGNUPS_VERIFY=false
	// 2. POST /identity/accounts/register/finish
	sendBody := map[string]any{
		"email":                  acc.email,
		"name":                   "Goatwarden E2E",
		"receiveMarketingEmails": false,
	}
	status, raw, err := httpJSON(http.MethodPost, baseURL+"/identity/accounts/register/send-verification-email", "", sendBody)
	if err != nil {
		return fmt.Errorf("send-verification-email: %w", err)
	}
	if status >= 200 && status < 300 {
		var verifyToken string
		if err := json.Unmarshal(raw, &verifyToken); err != nil || verifyToken == "" {
			return fmt.Errorf("unexpected verification token response (status %d): %s", status, string(raw))
		}
		finishBody := map[string]any{
			"email":                  acc.email,
			"name":                   "Goatwarden E2E",
			"masterPasswordHash":     acc.passwordHash,
			"masterPasswordHint":     "",
			"emailVerificationToken": verifyToken,
			"userSymmetricKey":       acc.protectedKey,
			"userAsymmetricKeys": map[string]string{
				"publicKey":           acc.pubKeyB64,
				"encryptedPrivateKey": acc.protectedPriv,
			},
			"kdf":           acc.kdf.Type,
			"kdfIterations": acc.kdf.Iterations,
		}
		if acc.kdf.Type == bitwarden.KDFArgon2id {
			finishBody["kdfMemory"] = acc.kdf.Memory
			finishBody["kdfParallelism"] = acc.kdf.Parallelism
		}
		fStatus, fRaw, err := httpJSON(http.MethodPost, baseURL+"/identity/accounts/register/finish", "", finishBody)
		if err != nil {
			return fmt.Errorf("register/finish: %w", err)
		}
		if fStatus < 200 || fStatus >= 300 {
			return fmt.Errorf("register/finish failed (%d): %s", fStatus, string(fRaw))
		}
		return nil
	}

	// Fallback for legacy /identity/accounts/register endpoint.
	legacyBody := map[string]any{
		"email":              acc.email,
		"name":               "Goatwarden E2E",
		"masterPasswordHash": acc.passwordHash,
		"key":                acc.protectedKey,
		"keys": map[string]string{
			"publicKey":           acc.pubKeyB64,
			"encryptedPrivateKey": acc.protectedPriv,
		},
		"kdf":           acc.kdf.Type,
		"kdfIterations": acc.kdf.Iterations,
	}
	if acc.kdf.Type == bitwarden.KDFArgon2id {
		legacyBody["kdfMemory"] = acc.kdf.Memory
		legacyBody["kdfParallelism"] = acc.kdf.Parallelism
	}
	lStatus, lRaw, err := httpJSON(http.MethodPost, baseURL+"/identity/accounts/register", "", legacyBody)
	if err != nil {
		return fmt.Errorf("legacy register: %w", err)
	}
	if lStatus < 200 || lStatus >= 300 {
		return fmt.Errorf("register failed (modern=%d:%s legacy=%d:%s)", status, string(raw), lStatus, string(lRaw))
	}
	return nil
}

func loginPasswordAccount(baseURL string, acc *vwAccount) error {
	form := url.Values{
		"grant_type":       {"password"},
		"scope":            {"api offline_access"},
		"client_id":        {"cli"},
		"username":         {acc.email},
		"password":         {acc.passwordHash},
		"deviceType":       {"8"},
		"deviceIdentifier": {uuid.NewString()},
		"deviceName":       {"goatwarden-e2e"},
	}
	req, err := http.NewRequest(http.MethodPost, baseURL+"/identity/connect/token", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Auth-Email", base64.RawURLEncoding.EncodeToString([]byte(acc.email)))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("token login failed (%d): %s", resp.StatusCode, string(body))
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tok); err != nil || tok.AccessToken == "" {
		return fmt.Errorf("decode token: %s", string(body))
	}
	acc.accessToken = tok.AccessToken

	// Fetch profile to learn user ID.
	status, pBody, err := httpJSON(http.MethodGet, baseURL+"/api/accounts/profile", acc.accessToken, nil)
	if err != nil || status < 200 || status >= 300 {
		return fmt.Errorf("get profile (%d, err=%v): %s", status, err, string(pBody))
	}
	var prof struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(pBody, &prof); err != nil || prof.ID == "" {
		return fmt.Errorf("decode profile id: %s", string(pBody))
	}
	acc.userID = prof.ID
	return nil
}

func enc(pt string, key *bitwarden.SymmetricKey) string {
	ct, err := bitwarden.EncryptBytes([]byte(pt), key, bitwarden.EncTypeAesCbc256HmacSha256B64)
	if err != nil {
		panic(err)
	}
	return ct
}

func httpJSON(method, targetURL, token string, payload any) (int, []byte, error) {
	var bodyReader io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, targetURL, bodyReader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	return resp.StatusCode, data, err
}

func runBootstrap() error {
	vwURL := strings.TrimRight(envOr("E2E_VAULTWARDEN_URL", "http://127.0.0.1:18090"), "/")
	tmpDir := mustEnv("E2E_TMP_DIR")
	approverToken := envOr("E2E_APPROVER_TOKEN", "e2e-vw-approver-token-0123456789")
	brokerURL := strings.TrimRight(envOr("E2E_BROKER_URL", "http://127.0.0.1:18091"), "/")

	fmt.Printf("[e2e-vw] Creating PBKDF2 Vaultwarden account on %s...\n", vwURL)
	acc, err := createVaultwardenAccount(vwURL, "gw-bot@example.test", "e2e-MasterPass-PBKDF2-!23", bitwarden.KDFConfig{
		Type:       bitwarden.KDFPBKDF2SHA256,
		Iterations: 100000,
	})
	if err != nil {
		return fmt.Errorf("create PBKDF2 account: %w", err)
	}

	// Obtain Personal API Key from live Vaultwarden.
	status, rawKeyResp, err := httpJSON(http.MethodPost, vwURL+"/api/accounts/api-key", acc.accessToken, map[string]string{
		"masterPasswordHash": acc.passwordHash,
	})
	if err != nil || status < 200 || status >= 300 {
		return fmt.Errorf("get personal api key (%d, err=%v): %s", status, err, string(rawKeyResp))
	}
	var apiKeyResp struct {
		APIKey string `json:"apiKey"`
	}
	if err := json.Unmarshal(rawKeyResp, &apiKeyResp); err != nil || apiKeyResp.APIKey == "" {
		return fmt.Errorf("decode apiKey: %s", string(rawKeyResp))
	}
	clientID := "user." + acc.userID
	clientSecret := apiKeyResp.APIKey
	fmt.Printf("[e2e-vw] Obtained Personal API Key for %s (client_id=%s)\n", acc.email, clientID)

	// Create personal folders: dev, app-config.
	createFolder := func(name string) (string, error) {
		st, b, err := httpJSON(http.MethodPost, vwURL+"/api/folders", acc.accessToken, map[string]string{
			"name": enc(name, acc.userSymKey),
		})
		if err != nil || st < 200 || st >= 300 {
			return "", fmt.Errorf("create folder %q (%d, err=%v): %s", name, st, err, string(b))
		}
		var out struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(b, &out); err != nil || out.ID == "" {
			return "", fmt.Errorf("decode folder %q id: %s", name, string(b))
		}
		return out.ID, nil
	}

	devFolderID, err := createFolder("dev")
	if err != nil {
		return err
	}
	appFolderID, err := createFolder("app-config")
	if err != nil {
		return err
	}

	// Create ciphers in dev folder: Login, SecureNote, and a soft-deleted SecureNote.
	createPersonalCipher := func(payload map[string]any) (string, error) {
		payload["encryptedFor"] = acc.userID
		st, b, err := httpJSON(http.MethodPost, vwURL+"/api/ciphers", acc.accessToken, payload)
		if err != nil || st < 200 || st >= 300 {
			return "", fmt.Errorf("create cipher (%d, err=%v): %s", st, err, string(b))
		}
		var out struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(b, &out); err != nil || out.ID == "" {
			return "", fmt.Errorf("decode cipher id: %s", string(b))
		}
		return out.ID, nil
	}

	if _, err := createPersonalCipher(map[string]any{
		"type":     bitwarden.CipherTypeLogin,
		"folderId": devFolderID,
		"name":     enc("DB_PASSWORD", acc.userSymKey),
		"notes":    enc("primary database credential", acc.userSymKey),
		"login": map[string]any{
			"username": enc(secretDBUser, acc.userSymKey),
			"password": enc(secretDBPassword, acc.userSymKey),
			"totp": enc("otpauth://totp/Goatwarden:DB?secret="+secretTOTPSeed+
				"&issuer=Goatwarden&algorithm=SHA1&digits=6&period=60", acc.userSymKey),
			"uris": []map[string]any{
				{"uri": enc("postgres://db.internal:5432", acc.userSymKey)},
			},
		},
		"fields": []map[string]any{
			{
				"type":  1,
				"name":  enc("API_TOKEN", acc.userSymKey),
				"value": enc(secretCustomToken, acc.userSymKey),
			},
		},
	}); err != nil {
		return err
	}

	if _, err := createPersonalCipher(map[string]any{
		"type":       bitwarden.CipherTypeSecureNote,
		"folderId":   devFolderID,
		"name":       enc("REDIS_URL", acc.userSymKey),
		"notes":      enc(secretRedisURL, acc.userSymKey),
		"secureNote": map[string]any{"type": 0},
	}); err != nil {
		return err
	}

	deletedID, err := createPersonalCipher(map[string]any{
		"type":       bitwarden.CipherTypeSecureNote,
		"folderId":   devFolderID,
		"name":       enc("DELETED_SECRET", acc.userSymKey),
		"notes":      enc(secretDeleted, acc.userSymKey),
		"secureNote": map[string]any{"type": 0},
	})
	if err != nil {
		return err
	}
	if st, b, err := httpJSON(http.MethodPut, vwURL+"/api/ciphers/"+deletedID+"/delete", acc.accessToken, nil); err != nil || st < 200 || st >= 300 {
		return fmt.Errorf("soft-delete cipher (%d, err=%v): %s", st, err, string(b))
	}

	if _, err := createPersonalCipher(map[string]any{
		"type": bitwarden.CipherTypeLogin,
		"name": enc("BAD_OTP", acc.userSymKey),
		"login": map[string]any{
			"totp": enc("otpauth://totp/%zz?secret="+secretTOTPSeed, acc.userSymKey),
		},
	}); err != nil {
		return err
	}

	// Single item for mode: "fields"
	if _, err := createPersonalCipher(map[string]any{
		"type":       bitwarden.CipherTypeSecureNote,
		"folderId":   appFolderID,
		"name":       enc("backend-env", acc.userSymKey),
		"secureNote": map[string]any{"type": 0},
		"fields": []map[string]any{
			{
				"type":  1,
				"name":  enc("JWT_SECRET", acc.userSymKey),
				"value": enc(secretJWTSecret, acc.userSymKey),
			},
			{
				"type":  0,
				"name":  enc("SENTRY_DSN", acc.userSymKey),
				"value": enc(secretSentryDSN, acc.userSymKey),
			},
		},
	}); err != nil {
		return err
	}

	// Create real Organization with RSA-OAEP encrypted org key & "prod-billing" Collection.
	rawOrgKey := make([]byte, 64)
	if _, err := rand.Read(rawOrgKey); err != nil {
		return err
	}
	orgSymKey, err := bitwarden.ParseSymmetricKey(rawOrgKey)
	if err != nil {
		return err
	}
	encOrgKey, err := bitwarden.EncryptRSABytes(rawOrgKey, &acc.rsaPriv.PublicKey, bitwarden.EncTypeRsa2048OaepSha1B64)
	if err != nil {
		return err
	}
	st, orgRaw, err := httpJSON(http.MethodPost, vwURL+"/api/organizations", acc.accessToken, map[string]any{
		"name":           "Acme E2E Org",
		"billingEmail":   acc.email,
		"planType":       0,
		"key":            encOrgKey,
		"collectionName": enc("prod-billing", orgSymKey),
	})
	if err != nil || st < 200 || st >= 300 {
		return fmt.Errorf("create organization (%d, err=%v): %s", st, err, string(orgRaw))
	}
	var orgResp struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(orgRaw, &orgResp); err != nil || orgResp.ID == "" {
		return fmt.Errorf("decode org id: %s", string(orgRaw))
	}

	// Find collection ID via /api/sync.
	st, syncRaw, err := httpJSON(http.MethodGet, vwURL+"/api/sync", acc.accessToken, nil)
	if err != nil || st < 200 || st >= 300 {
		return fmt.Errorf("sync after org create (%d, err=%v): %s", st, err, string(syncRaw))
	}
	var syncObj bitwarden.SyncResponse
	if err := json.Unmarshal(syncRaw, &syncObj); err != nil {
		return fmt.Errorf("decode sync: %w", err)
	}
	var billingColID string
	for _, col := range syncObj.Collections {
		if col.OrganizationID == orgResp.ID {
			billingColID = col.ID
			break
		}
	}
	if billingColID == "" {
		return fmt.Errorf("could not find collection created for org %s", orgResp.ID)
	}

	// Create Organization Cipher using a per-cipher symmetric key (modern Bitwarden/Vaultwarden format).
	rawCipherKey := make([]byte, 64)
	if _, err := rand.Read(rawCipherKey); err != nil {
		return err
	}
	cipherSymKey, err := bitwarden.ParseSymmetricKey(rawCipherKey)
	if err != nil {
		return err
	}
	encCipherKey, err := bitwarden.EncryptBytes(rawCipherKey, orgSymKey, bitwarden.EncTypeAesCbc256HmacSha256B64)
	if err != nil {
		return err
	}
	st, orgCipherRaw, err := httpJSON(http.MethodPost, vwURL+"/api/ciphers/create", acc.accessToken, map[string]any{
		"collectionIds": []string{billingColID},
		"cipher": map[string]any{
			"type":           bitwarden.CipherTypeSecureNote,
			"organizationId": orgResp.ID,
			"encryptedFor":   acc.userID,
			"key":            encCipherKey,
			"name":           enc("STRIPE_API_KEY", cipherSymKey),
			"notes":          enc(secretStripeKey, cipherSymKey),
			"secureNote":     map[string]any{"type": 0},
		},
	})
	if err != nil || st < 200 || st >= 300 {
		return fmt.Errorf("create org cipher (%d, err=%v): %s", st, err, string(orgCipherRaw))
	}
	fmt.Printf("[e2e-vw] Seeded Folders, Fields item, and Org Collection (%s) on live Vaultwarden\n", orgResp.ID)

	// Account 2: Argon2id KDF account for testing password auth + Argon2id decryption against live Vaultwarden.
	fmt.Printf("[e2e-vw] Creating Argon2id Vaultwarden account...\n")
	argonAcc, err := createVaultwardenAccount(vwURL, "gw-argon2@example.test", "e2e-MasterPass-Argon2id-!89", bitwarden.KDFConfig{
		Type:        bitwarden.KDFArgon2id,
		Iterations:  2,
		Memory:      16,
		Parallelism: 2,
	})
	if err != nil {
		return fmt.Errorf("create Argon2id account: %w", err)
	}
	st, afRaw, err := httpJSON(http.MethodPost, vwURL+"/api/folders", argonAcc.accessToken, map[string]string{
		"name": enc("argon", argonAcc.userSymKey),
	})
	if err != nil || st < 200 || st >= 300 {
		return fmt.Errorf("create argon folder (%d, err=%v): %s", st, err, string(afRaw))
	}
	var afOut struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(afRaw, &afOut); err != nil || afOut.ID == "" {
		return fmt.Errorf("decode argon folder id: %s", string(afRaw))
	}
	if st, b, err := httpJSON(http.MethodPost, vwURL+"/api/ciphers", argonAcc.accessToken, map[string]any{
		"type":         bitwarden.CipherTypeSecureNote,
		"folderId":     afOut.ID,
		"encryptedFor": argonAcc.userID,
		"name":         enc("ARGON_SECRET", argonAcc.userSymKey),
		"notes":        enc(secretArgonVal, argonAcc.userSymKey),
		"secureNote":   map[string]any{"type": 0},
	}); err != nil || st < 200 || st >= 300 {
		return fmt.Errorf("create argon cipher (%d, err=%v): %s", st, err, string(b))
	}

	// Write goatwarden.yaml for Broker container (talks to http://vaultwarden:80 inside Docker network).
	gwYAML := fmt.Sprintf(`server:
  listen_addr: ":8080"
  external_url: %q
  request_default_ttl: 5m
  request_max_ttl: 30m
  grant_ttl: 60s
database:
  path: "/data/goatwarden.db"
log:
  level: "debug"
web:
  session_secret: "e2e-vw-session-secret-0123456789abcdef"
  cookie_secure: false
approvers:
  - id: "alice"
    token: %q
provider:
  type: "bitwarden"
  bitwarden:
    base_url: "http://vaultwarden:80"
    auth_mode: "api_key"
    client_id: "env:BITWARDEN_CLIENT_ID"
    client_secret: "env:BITWARDEN_CLIENT_SECRET"
    master_password: "env:BITWARDEN_MASTER_PASSWORD"
    timeout: 15s
  namespaces:
    dev:
      folder: "dev"
      mode: "item"
    dev/user:
      folder: "dev"
      mode: "item"
      field: "username"
    dev/custom:
      folder: "dev"
      mode: "item"
      field: "field:API_TOKEN"
    dev/otp:
      folder: "dev"
      item: "DB_PASSWORD"
      mode: "item"
      field: "totp"
    dev/bad-otp:
      item: "BAD_OTP"
      mode: "item"
      field: "totp"
    app/env:
      folder: "app-config"
      item: "backend-env"
      mode: "fields"
    prod/billing:
      organization_id: %q
      collection: "prod-billing"
      mode: "item"
policy:
  rules:
    - name: "deny-prod-env-dump"
      secret_refs: ["prod/**"]
      modes: ["cli"]
      command_regex: "(^|[;&|\\s])(env|printenv|set)"
      effect: "deny"
    - name: "auto-approve-dev-and-app"
      agent_tags: ["dev"]
      secret_refs: ["dev/*", "dev/**", "app/**"]
      modes: ["cli", "api"]
      effect: "auto_approve"
    - name: "require-approval-prod-billing"
      agent_tags: ["prod"]
      secret_refs: ["prod/billing/*"]
      modes: ["cli"]
      effect: "require_approval"
`, brokerURL, approverToken, orgResp.ID)

	if err := os.WriteFile(filepath.Join(tmpDir, "goatwarden.yaml"), []byte(gwYAML), 0o644); err != nil {
		return err
	}

	meta := bootstrapMeta{
		ClientID:       clientID,
		ClientSecret:   clientSecret,
		MasterPassword: acc.masterPassword,
		Email:          acc.email,
		OrgID:          orgResp.ID,
		ArgonEmail:     argonAcc.email,
		ArgonPassword:  argonAcc.masterPassword,
		ArgonSecret:    secretArgonVal,
	}
	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "vaultwarden_meta.json"), metaBytes, 0o600); err != nil {
		return err
	}

	envSh := fmt.Sprintf("export E2E_BW_CLIENT_ID=%q\nexport E2E_BW_CLIENT_SECRET=%q\nexport E2E_BW_MASTER_PASSWORD=%q\n",
		clientID, clientSecret, acc.masterPassword)
	if err := os.WriteFile(filepath.Join(tmpDir, "vaultwarden_env.sh"), []byte(envSh), 0o600); err != nil {
		return err
	}
	fmt.Println("[e2e-vw] Bootstrap completed cleanly.")
	return nil
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// liveRFC6238 is an independent TOTP implementation for the E2E assertion so
// the expected code is not produced by the production generator under test.
func liveRFC6238(seedB32 string, t time.Time, period int64, digits int) string {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(seedB32)
	if err != nil {
		panic(fmt.Sprintf("decode totp seed: %v", err))
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(t.Unix())/uint64(period))
	mac := hmac.New(sha1.New, key)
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

func runVerify() error {
	vwURL := strings.TrimRight(envOr("E2E_VAULTWARDEN_URL", "http://127.0.0.1:18090"), "/")
	brokerURL := strings.TrimRight(envOr("E2E_BROKER_URL", "http://127.0.0.1:18091"), "/")
	approverToken := envOr("E2E_APPROVER_TOKEN", "e2e-vw-approver-token-0123456789")
	gwBin := mustEnv("E2E_GOATWARDEN_BIN")
	tmpDir := mustEnv("E2E_TMP_DIR")

	metaBytes, err := os.ReadFile(filepath.Join(tmpDir, "vaultwarden_meta.json"))
	if err != nil {
		return err
	}
	var meta bootstrapMeta
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		return err
	}

	// 1. Create Agent via CLI.
	fmt.Println("[e2e-vw] 1. Creating Agent via goatwarden admin CLI...")
	createCmd := exec.Command(gwBin, "admin", "agents", "create", "--name", "vw-e2e-agent", "--tag", "dev", "--tag", "prod", "--json")
	createCmd.Env = append(os.Environ(),
		"GOATWARDEN_URL="+brokerURL,
		"GOATWARDEN_APPROVER_TOKEN="+approverToken,
	)
	out, err := createCmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("create agent failed: %v\n%s", err, string(out))
	}
	var createdAgent struct {
		ID     string `json:"id"`
		APIKey string `json:"api_key"`
	}
	if err := json.Unmarshal(out, &createdAgent); err != nil || createdAgent.APIKey == "" {
		return fmt.Errorf("parse created agent: %s", string(out))
	}

	agentEnv := append(os.Environ(),
		"GOATWARDEN_URL="+brokerURL,
		"GOATWARDEN_TOKEN="+createdAgent.APIKey,
	)

	// 2. goatwarden list against REAL Vaultwarden!
	fmt.Println("[e2e-vw] 2. Verifying goatwarden list against live Vaultwarden...")
	listCmd := exec.Command(gwBin, "list", "--json")
	listCmd.Env = agentEnv
	listOut, err := listCmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("goatwarden list failed: %v\n%s", err, string(listOut))
	}
	var listed struct {
		Secrets []struct {
			SecretRef string `json:"secret_ref"`
			Policy    string `json:"policy"`
		} `json:"secrets"`
	}
	if err := json.Unmarshal(listOut, &listed); err != nil {
		return fmt.Errorf("decode list output: %v\n%s", err, string(listOut))
	}
	var refs []string
	for _, item := range listed.Secrets {
		refs = append(refs, item.SecretRef)
	}
	slices.Sort(refs)
	wantRefs := []string{
		"app/env/JWT_SECRET",
		"app/env/SENTRY_DSN",
		"dev/DB_PASSWORD",
		"dev/REDIS_URL",
		"dev/bad-otp/BAD_OTP",
		"dev/custom/DB_PASSWORD",
		"dev/custom/REDIS_URL",
		"dev/otp/DB_PASSWORD",
		"dev/user/DB_PASSWORD",
		"dev/user/REDIS_URL",
		"prod/billing/STRIPE_API_KEY",
	}
	if !slices.Equal(refs, wantRefs) {
		return fmt.Errorf("listed refs = %v, want %v", refs, wantRefs)
	}
	for _, forbidden := range []string{secretDBPassword, secretRedisURL, secretJWTSecret, secretStripeKey, secretDeleted, secretTOTPSeed, "DELETED_SECRET"} {
		if strings.Contains(string(listOut), forbidden) {
			return fmt.Errorf("list output leaked forbidden token %q", forbidden)
		}
	}
	fmt.Printf("   -> Discovered all %d Secret References (zero values, deleted item skipped).\n", len(refs))

	// 3. Auto-approved goatwarden run across folder items, explicit fields, and mode: "fields"!
	fmt.Println("[e2e-vw] 3. Verifying auto-approved JIT fetch & scrubbing (Folder items + Fields mode)...")
	pyCheck := `import hashlib, os, sys
for k in ["DB_PASSWORD", "REDIS_URL", "DB_USER", "CUSTOM_TOK", "JWT_SECRET", "SENTRY_DSN"]:
    v = os.environ[k]
    print(f"HASH:{k}={hashlib.sha256(v.encode()).hexdigest()}")
print("LEAK_STDOUT:" + os.environ["DB_PASSWORD"] + ":" + os.environ["JWT_SECRET"])
sys.stderr.write("LEAK_STDERR:" + os.environ["REDIS_URL"] + "\n")
`
	runCmd := exec.Command(gwBin, "run",
		"-s", "dev/DB_PASSWORD",
		"-s", "dev/REDIS_URL",
		"-s", "DB_USER=dev/user/DB_PASSWORD",
		"-s", "CUSTOM_TOK=dev/custom/DB_PASSWORD",
		"-s", "app/env/JWT_SECRET",
		"-s", "app/env/SENTRY_DSN",
		"-r", "Vaultwarden E2E dev+fields verification",
		"--", "python3", "-c", pyCheck,
	)
	runCmd.Env = agentEnv
	var stdoutBuf, stderrBuf bytes.Buffer
	runCmd.Stdout = &stdoutBuf
	runCmd.Stderr = &stderrBuf
	if err := runCmd.Run(); err != nil {
		return fmt.Errorf("auto-approve goatwarden run failed: %v\nstdout=%s\nstderr=%s", err, stdoutBuf.String(), stderrBuf.String())
	}

	wantHashes := map[string]string{
		"DB_PASSWORD": sha256Hex(secretDBPassword),
		"REDIS_URL":   sha256Hex(secretRedisURL),
		"DB_USER":     sha256Hex(secretDBUser),
		"CUSTOM_TOK":  sha256Hex(secretCustomToken),
		"JWT_SECRET":  sha256Hex(secretJWTSecret),
		"SENTRY_DSN":  sha256Hex(secretSentryDSN),
	}
	var receipt struct {
		ApprovalSource string `json:"approval_source"`
		GrantMode      string `json:"grant_mode"`
		Stdout         string `json:"stdout"`
		Stderr         string `json:"stderr"`
	}
	if err := json.Unmarshal(stdoutBuf.Bytes(), &receipt); err != nil || receipt.ApprovalSource != "policy" || receipt.GrantMode != "one_shot" {
		return fmt.Errorf("invalid default command receipt: %v", err)
	}
	stdoutStr := receipt.Stdout
	stderrStr := receipt.Stderr
	for k, h := range wantHashes {
		if !strings.Contains(stdoutStr, "HASH:"+k+"="+h) {
			return fmt.Errorf("missing expected SHA-256 hash for %s in stdout:\n%s", k, stdoutStr)
		}
	}
	for _, rawSec := range []string{secretDBPassword, secretRedisURL, secretJWTSecret, secretCustomToken} {
		if strings.Contains(stdoutStr, rawSec) || strings.Contains(stderrStr, rawSec) {
			return fmt.Errorf("raw secret %q was NOT scrubbed from child output", rawSec)
		}
	}
	fmt.Println("   -> All 6 Vaultwarden secrets matched SHA-256 and were scrubbed from stdout/stderr.")

	// 4. Policy deny test.
	fmt.Println("[e2e-vw] 4. Verifying Policy deny on prod/billing env dump...")
	denyCmd := exec.Command(gwBin, "run", "-s", "prod/billing/STRIPE_API_KEY", "--", "env")
	denyCmd.Env = agentEnv
	err = denyCmd.Run()
	var exitErr *exec.ExitError
	if err == nil || !errorsAs(err, &exitErr) || exitErr.ExitCode() != 77 {
		return fmt.Errorf("expected exit code 77 on policy deny, got err=%v", err)
	}
	fmt.Println("   -> Denied cleanly with exit code 77.")

	// 5. Human-in-the-loop approval for Organization Collection + RSA-OAEP org key + per-cipher key!
	fmt.Println("[e2e-vw] 5. Verifying human approval + Organization Collection + per-cipher key decryption...")
	prodPy := `import hashlib, os
v = os.environ["STRIPE_API_KEY"]
print("ORG_HASH=" + hashlib.sha256(v.encode()).hexdigest())
print("ORG_LEAK=" + v)
`
	prodCmd := exec.Command(gwBin, "run", "--stream",
		"-s", "prod/billing/STRIPE_API_KEY",
		"-r", "Vaultwarden E2E org collection billing check",
		"--timeout", "30s",
		"--", "python3", "-c", prodPy,
	)
	prodCmd.Env = agentEnv
	var prodOut, prodErr bytes.Buffer
	prodCmd.Stdout = &prodOut
	prodCmd.Stderr = &prodErr
	if err := prodCmd.Start(); err != nil {
		return fmt.Errorf("start prod run: %w", err)
	}

	// Poll /v1/approvals?status=pending and approve it as alice.
	approved := false
	for range 40 {
		st, body, err := httpJSON(http.MethodGet, brokerURL+"/v1/approvals?status=pending", approverToken, nil)
		if err == nil && st == http.StatusOK {
			var listResp struct {
				Approvals []struct {
					ID string `json:"id"`
				} `json:"approvals"`
			}
			_ = json.Unmarshal(body, &listResp)
			if len(listResp.Approvals) > 0 {
				reqID := listResp.Approvals[0].ID
				ast, abody, aerr := httpJSON(http.MethodPost, brokerURL+"/v1/approvals/"+reqID+"/approve", approverToken, map[string]any{
					"note": "Approved Vaultwarden E2E",
				})
				if aerr != nil || ast < 200 || ast >= 300 {
					return fmt.Errorf("approve request %s failed (%d, err=%v): %s", reqID, ast, aerr, string(abody))
				}
				approved = true
				break
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !approved {
		_ = prodCmd.Process.Kill()
		return fmt.Errorf("timed out waiting for pending prod approval; stderr=%s", prodErr.String())
	}
	if err := prodCmd.Wait(); err != nil {
		return fmt.Errorf("approved prod run failed: %v\nstdout=%s\nstderr=%s", err, prodOut.String(), prodErr.String())
	}
	if !strings.Contains(prodOut.String(), "ORG_HASH="+sha256Hex(secretStripeKey)) {
		return fmt.Errorf("org collection secret hash mismatch:\n%s", prodOut.String())
	}
	if strings.Contains(prodOut.String(), secretStripeKey) {
		return fmt.Errorf("org collection secret leaked in stdout")
	}
	fmt.Println("   -> Organization Collection secret (RSA-OAEP + per-cipher key) decrypted, verified, and scrubbed.")

	// 6. Verify live Argon2id + auth_mode: "password" directly against the live Vaultwarden server.
	fmt.Println("[e2e-vw] 6. Verifying Argon2id KDF + password auth directly against live Vaultwarden...")
	argonProv, err := bitwarden.New(bitwarden.Options{
		BaseURL:        vwURL,
		AuthMode:       bitwarden.AuthModePassword,
		Email:          meta.ArgonEmail,
		MasterPassword: meta.ArgonPassword,
		Namespaces: map[string]bitwarden.NamespaceConfig{
			"argon": {Folder: "argon", Mode: bitwarden.ModeItem},
		},
	})
	if err != nil {
		return fmt.Errorf("init argon2id provider: %w", err)
	}
	defer func() { _ = argonProv.Close() }()

	argonKeys, err := argonProv.ListSecrets(context.Background(), "argon")
	if err != nil || !slices.Equal(argonKeys, []string{"ARGON_SECRET"}) {
		return fmt.Errorf("argon2id ListSecrets = %v, err=%v", argonKeys, err)
	}
	argonVals, err := argonProv.FetchSecrets(context.Background(), "argon", []string{"ARGON_SECRET"})
	if err != nil || argonVals["ARGON_SECRET"] != meta.ArgonSecret {
		return fmt.Errorf("argon2id FetchSecrets = %v, err=%v", argonVals, err)
	}
	fmt.Println("   -> Argon2id KDF + password auth succeeded against live Vaultwarden.")

	// 7. Redeem both a valid TOTP and a malformed encrypted authenticator URI.
	fmt.Println("[e2e-vw] 7. Verifying TOTP redemption and safe errors...")
	redeem := func(ref string) (int, []byte, error) {
		status, body, err := httpJSON(http.MethodPost, brokerURL+"/v1/requests", createdAgent.APIKey, map[string]any{
			"secret_refs": []string{ref}, "mode": "api", "action": "verify TOTP",
		})
		if err != nil || status != http.StatusCreated {
			return 0, nil, fmt.Errorf("create TOTP request (status %d, err %v)", status, err)
		}
		var req struct{ ID, Status string }
		if err := json.Unmarshal(body, &req); err != nil || req.ID == "" || req.Status != "approved" {
			return 0, nil, fmt.Errorf("expected approved TOTP request (status %q, err %v)", req.Status, err)
		}
		return httpJSON(http.MethodPost, brokerURL+"/v1/requests/"+req.ID+"/redeem", createdAgent.APIKey, nil)
	}
	const otpRef = "dev/otp/DB_PASSWORD"
	before := time.Now()
	status, body, err := redeem(otpRef)
	after := time.Now()
	if err != nil || status != http.StatusOK {
		return fmt.Errorf("redeem TOTP (status %d, err %v)", status, err)
	}
	var redeemed struct{ Secrets map[string]string }
	if err := json.Unmarshal(body, &redeemed); err != nil || len(redeemed.Secrets) != 1 {
		return fmt.Errorf("invalid TOTP redemption response")
	}
	code := redeemed.Secrets[otpRef]
	if code != liveRFC6238(secretTOTPSeed, before, 60, 6) && code != liveRFC6238(secretTOTPSeed, after, 60, 6) {
		return fmt.Errorf("redeemed TOTP did not match an independent RFC6238 code")
	}
	status, body, err = redeem("dev/bad-otp/BAD_OTP")
	if err != nil || status != http.StatusBadGateway || bytes.Contains(body, []byte(secretTOTPSeed)) {
		return fmt.Errorf("expected a safe provider failure for malformed TOTP (status %d, err %v)", status, err)
	}
	logs, err := exec.Command("docker", "compose", "-f", "e2e/docker-compose.vaultwarden.yml", "logs", "goatwarden").Output()
	if err != nil {
		return fmt.Errorf("read broker logs: %w", err)
	}
	if !bytes.Contains(logs, []byte("invalid otpauth uri")) || bytes.Contains(logs, []byte(secretTOTPSeed)) {
		return fmt.Errorf("expected a redacted TOTP diagnostic in broker logs")
	}
	fmt.Println("   -> Approved TOTP matched RFC6238; malformed TOTP returned 502 with a redacted Broker log.")

	// 8. Verify zero secrets at rest in Broker SQLite files.
	fmt.Println("[e2e-vw] 8. Verifying zero plaintext secrets at rest in SQLite files...")
	allSecrets := []string{
		secretDBPassword,
		secretRedisURL,
		secretCustomToken,
		secretJWTSecret,
		secretSentryDSN,
		secretStripeKey,
		meta.MasterPassword,
		meta.ClientSecret,
		secretTOTPSeed,
	}
	for _, fname := range []string{"goatwarden.db", "goatwarden.db-wal", "goatwarden.db-shm"} {
		data, err := os.ReadFile(filepath.Join(tmpDir, "data", fname))
		if os.IsNotExist(err) && fname != "goatwarden.db" {
			continue
		}
		if err != nil {
			return err
		}
		for _, sec := range allSecrets {
			if bytes.Contains(data, []byte(sec)) {
				return fmt.Errorf("plaintext secret found in SQLite file %s", fname)
			}
		}
	}
	fmt.Println("   -> Confirmed zero plaintext secrets in SQLite database files.")
	return nil
}

func errorsAs(err error, target **exec.ExitError) bool {
	if ee, ok := err.(*exec.ExitError); ok {
		*target = ee
		return true
	}
	return false
}
