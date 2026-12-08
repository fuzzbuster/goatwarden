package bitwarden_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/goatwarden/goatwarden/internal/provider/bitwarden"
)

func TestDeriveMasterKeyPBKDF2AndArgon2id(t *testing.T) {
	pbkdf2Key1, err := bitwarden.DeriveMasterKey("correct-horse-battery-staple", "Alice@Example.COM ", bitwarden.KDFConfig{
		Type:       bitwarden.KDFPBKDF2SHA256,
		Iterations: 5000,
	})
	if err != nil {
		t.Fatalf("DeriveMasterKey(PBKDF2) failed: %v", err)
	}
	if len(pbkdf2Key1) != 32 {
		t.Fatalf("expected 32-byte master key, got %d", len(pbkdf2Key1))
	}

	// Email normalization must yield identical key.
	pbkdf2Key2, err := bitwarden.DeriveMasterKey("correct-horse-battery-staple", "alice@example.com", bitwarden.KDFConfig{
		Type:       bitwarden.KDFPBKDF2SHA256,
		Iterations: 5000,
	})
	if err != nil {
		t.Fatalf("DeriveMasterKey(PBKDF2 normalized) failed: %v", err)
	}
	if !bytes.Equal(pbkdf2Key1, pbkdf2Key2) {
		t.Fatal("expected normalized email to produce identical PBKDF2 master key")
	}

	hash1, err := bitwarden.HashMasterPassword(pbkdf2Key1, "correct-horse-battery-staple")
	if err != nil {
		t.Fatalf("HashMasterPassword failed: %v", err)
	}
	decodedHash, err := base64.StdEncoding.DecodeString(hash1)
	if err != nil || len(decodedHash) != 32 {
		t.Fatalf("expected valid 32-byte base64 password hash, got %q (err=%v)", hash1, err)
	}

	argonKey1, err := bitwarden.DeriveMasterKey("correct-horse-battery-staple", "Alice@Example.COM", bitwarden.KDFConfig{
		Type:        bitwarden.KDFArgon2id,
		Iterations:  2,
		Memory:      16, // 16 MiB
		Parallelism: 2,
	})
	if err != nil {
		t.Fatalf("DeriveMasterKey(Argon2id) failed: %v", err)
	}
	if len(argonKey1) != 32 {
		t.Fatalf("expected 32-byte argon2id master key, got %d", len(argonKey1))
	}
	if bytes.Equal(pbkdf2Key1, argonKey1) {
		t.Fatal("expected PBKDF2 and Argon2id master keys to differ")
	}

	argonKey2, err := bitwarden.DeriveMasterKey("correct-horse-battery-staple", "alice@example.com", bitwarden.KDFConfig{
		Type:        bitwarden.KDFArgon2id,
		Iterations:  2,
		Memory:      16,
		Parallelism: 2,
	})
	if err != nil {
		t.Fatalf("DeriveMasterKey(Argon2id normalized) failed: %v", err)
	}
	if !bytes.Equal(argonKey1, argonKey2) {
		t.Fatal("expected normalized email to produce identical Argon2id master key")
	}

	stretched, err := bitwarden.StretchMasterKey(argonKey1)
	if err != nil {
		t.Fatalf("StretchMasterKey failed: %v", err)
	}
	defer stretched.Zero()
	if len(stretched.EncKey) != 32 || len(stretched.MacKey) != 32 {
		t.Fatalf("expected 32-byte enc and mac keys, got %d and %d", len(stretched.EncKey), len(stretched.MacKey))
	}
	if bytes.Equal(stretched.EncKey, stretched.MacKey) {
		t.Fatal("expected HKDF-expanded enc and mac keys to differ")
	}
}

func TestSymmetricEncryptDecryptAndTamperDetection(t *testing.T) {
	rawKey := make([]byte, 64)
	if _, err := rand.Read(rawKey); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	symKey, err := bitwarden.ParseSymmetricKey(rawKey)
	if err != nil {
		t.Fatalf("ParseSymmetricKey: %v", err)
	}
	defer symKey.Zero()

	payloads := []string{
		"",
		"x",
		"0123456789abcdef", // exact 16-byte AES block
		"sk_live_51NexampleSecretValueWithUnicode_密钥测试_🔑",
	}

	for _, encType := range []int{bitwarden.EncTypeAesCbc256B64, bitwarden.EncTypeAesCbc256HmacSha256B64} {
		for _, pt := range payloads {
			ct, err := bitwarden.EncryptBytes([]byte(pt), symKey, encType)
			if err != nil {
				t.Fatalf("EncryptBytes(type=%d) failed: %v", encType, err)
			}
			got, err := bitwarden.DecryptString(ct, symKey)
			if err != nil {
				t.Fatalf("DecryptString(type=%d) failed: %v", encType, err)
			}
			if got != pt {
				t.Fatalf("round-trip mismatch (type=%d): got %q, want %q", encType, got, pt)
			}
		}
	}

	// Tamper with MAC on EncType 2 and ensure verification fails before decryption.
	ct, err := bitwarden.EncryptBytes([]byte("top-secret-value"), symKey, bitwarden.EncTypeAesCbc256HmacSha256B64)
	if err != nil {
		t.Fatalf("EncryptBytes: %v", err)
	}
	parts := strings.Split(strings.TrimPrefix(ct, "2."), "|")
	if len(parts) != 3 {
		t.Fatalf("unexpected EncType 2 format: %q", ct)
	}
	macBytes, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode mac: %v", err)
	}
	macBytes[0] ^= 0xff
	tamperedMAC := "2." + parts[0] + "|" + parts[1] + "|" + base64.StdEncoding.EncodeToString(macBytes)
	if _, err := bitwarden.DecryptString(tamperedMAC, symKey); err == nil {
		t.Fatal("expected MAC verification failure on tampered MAC")
	}

	// Tamper with ciphertext on EncType 2.
	ctBytes, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode ct: %v", err)
	}
	ctBytes[0] ^= 0x01
	tamperedCT := "2." + parts[0] + "|" + base64.StdEncoding.EncodeToString(ctBytes) + "|" + parts[2]
	if _, err := bitwarden.DecryptString(tamperedCT, symKey); err == nil {
		t.Fatal("expected MAC verification failure on tampered ciphertext")
	}
}

func TestRSAOrganizationKeyRoundTrip(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}

	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	parsed8, err := bitwarden.ParseRSAPrivateKey(pkcs8DER)
	if err != nil {
		t.Fatalf("ParseRSAPrivateKey(PKCS8): %v", err)
	}

	pkcs1DER := x509.MarshalPKCS1PrivateKey(priv)
	parsed1, err := bitwarden.ParseRSAPrivateKey(pkcs1DER)
	if err != nil {
		t.Fatalf("ParseRSAPrivateKey(PKCS1): %v", err)
	}

	orgSecret := make([]byte, 64)
	if _, err := rand.Read(orgSecret); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	for _, encType := range []int{bitwarden.EncTypeRsa2048OaepSha256B64, bitwarden.EncTypeRsa2048OaepSha1B64} {
		ct, err := bitwarden.EncryptRSABytes(orgSecret, &priv.PublicKey, encType)
		if err != nil {
			t.Fatalf("EncryptRSABytes(type=%d): %v", encType, err)
		}
		pt8, err := bitwarden.DecryptRSABytes(ct, parsed8)
		if err != nil || !bytes.Equal(pt8, orgSecret) {
			t.Fatalf("DecryptRSABytes(PKCS8, type=%d) mismatch: err=%v", encType, err)
		}
		pt1, err := bitwarden.DecryptRSABytes(ct, parsed1)
		if err != nil || !bytes.Equal(pt1, orgSecret) {
			t.Fatalf("DecryptRSABytes(PKCS1, type=%d) mismatch: err=%v", encType, err)
		}
	}
}
