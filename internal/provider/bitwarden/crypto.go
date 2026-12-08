package bitwarden

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/pbkdf2"
)

const (
	// KDFPBKDF2SHA256 is Bitwarden's PBKDF2-HMAC-SHA256 key derivation algorithm.
	KDFPBKDF2SHA256 = 0
	// KDFArgon2id is Bitwarden's Argon2id key derivation algorithm.
	KDFArgon2id = 1

	// Bitwarden CipherString encryption type identifiers.
	EncTypeAesCbc256B64                = 0
	EncTypeAesCbc256HmacSha256B64      = 2
	EncTypeRsa2048OaepSha256B64        = 3
	EncTypeRsa2048OaepSha1B64          = 4
	EncTypeRsa2048OaepSha256HmacSha256 = 5
	EncTypeRsa2048OaepSha1HmacSha256   = 6
)

// KDFConfig describes the account KDF parameters returned by prelogin or token endpoints.
type KDFConfig struct {
	Type        int
	Iterations  int
	Memory      int // MiB, used for Argon2id
	Parallelism int // threads, used for Argon2id
}

// SymmetricKey holds the AES-256 encryption key and optional HMAC-SHA256 authentication key.
type SymmetricKey struct {
	EncKey []byte
	MacKey []byte
}

// Zero overwrites key bytes in memory.
func (k *SymmetricKey) Zero() {
	if k == nil {
		return
	}
	clear(k.EncKey)
	clear(k.MacKey)
	k.EncKey = nil
	k.MacKey = nil
}

// CipherString represents a parsed Bitwarden encrypted string ("<type>.<parts>").
type CipherString struct {
	Type       int
	IV         []byte
	Ciphertext []byte
	MAC        []byte
}

// NormalizeEmail normalizes an email address for Bitwarden KDF salt and Auth-Email header.
func NormalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// DeriveMasterKey derives the 32-byte Bitwarden Master Key using PBKDF2-SHA256 or Argon2id.
func DeriveMasterKey(masterPassword, email string, kdf KDFConfig) ([]byte, error) {
	if masterPassword == "" {
		return nil, errors.New("bitwarden master password is empty")
	}
	emailNorm := NormalizeEmail(email)
	if emailNorm == "" {
		return nil, errors.New("bitwarden email is required for key derivation")
	}

	switch kdf.Type {
	case KDFPBKDF2SHA256:
		if kdf.Iterations <= 0 {
			return nil, fmt.Errorf("bitwarden pbkdf2 iterations must be positive, got %d", kdf.Iterations)
		}
		return pbkdf2.Key([]byte(masterPassword), []byte(emailNorm), kdf.Iterations, 32, sha256.New), nil
	case KDFArgon2id:
		if kdf.Iterations <= 0 {
			return nil, fmt.Errorf("bitwarden argon2id iterations must be positive, got %d", kdf.Iterations)
		}
		if kdf.Memory <= 0 {
			return nil, fmt.Errorf("bitwarden argon2id memory (MiB) must be positive, got %d", kdf.Memory)
		}
		if kdf.Parallelism <= 0 || kdf.Parallelism > 255 {
			return nil, fmt.Errorf("bitwarden argon2id parallelism must be between 1 and 255, got %d", kdf.Parallelism)
		}
		salt := sha256.Sum256([]byte(emailNorm))
		// Bitwarden transmits kdfMemory in MiB; argon2.IDKey expects KiB.
		memKiB := uint32(kdf.Memory) * 1024
		return argon2.IDKey(
			[]byte(masterPassword),
			salt[:],
			uint32(kdf.Iterations),
			memKiB,
			uint8(kdf.Parallelism),
			32,
		), nil
	default:
		return nil, fmt.Errorf("unsupported bitwarden kdf type %d", kdf.Type)
	}
}

// HashMasterPassword computes the base64-encoded authentication hash sent on password grant login.
func HashMasterPassword(masterKey []byte, masterPassword string) (string, error) {
	if len(masterKey) != 32 {
		return "", fmt.Errorf("bitwarden master key must be 32 bytes, got %d", len(masterKey))
	}
	hash := pbkdf2.Key(masterKey, []byte(masterPassword), 1, 32, sha256.New)
	defer clear(hash)
	return base64.StdEncoding.EncodeToString(hash), nil
}

// StretchMasterKey expands a 32-byte Master Key into separate 32-byte encryption and MAC keys
// using HKDF-Expand (SHA-256) with info labels "enc" and "mac".
func StretchMasterKey(masterKey []byte) (*SymmetricKey, error) {
	if len(masterKey) != 32 {
		return nil, fmt.Errorf("bitwarden master key must be 32 bytes, got %d", len(masterKey))
	}
	encKey, err := hkdf.Expand(sha256.New, masterKey, "enc", 32)
	if err != nil {
		return nil, fmt.Errorf("hkdf expand enc key: %w", err)
	}
	macKey, err := hkdf.Expand(sha256.New, masterKey, "mac", 32)
	if err != nil {
		clear(encKey)
		return nil, fmt.Errorf("hkdf expand mac key: %w", err)
	}
	return &SymmetricKey{
		EncKey: encKey,
		MacKey: macKey,
	}, nil
}

// ParseSymmetricKey splits a decrypted 64-byte (enc+mac) or legacy 32-byte (enc-only) key blob.
func ParseSymmetricKey(raw []byte) (*SymmetricKey, error) {
	switch len(raw) {
	case 64:
		enc := make([]byte, 32)
		mac := make([]byte, 32)
		copy(enc, raw[:32])
		copy(mac, raw[32:64])
		return &SymmetricKey{EncKey: enc, MacKey: mac}, nil
	case 32:
		enc := make([]byte, 32)
		copy(enc, raw)
		return &SymmetricKey{EncKey: enc}, nil
	default:
		return nil, fmt.Errorf("unexpected bitwarden symmetric key length: %d", len(raw))
	}
}

// ParseCipherString parses a Bitwarden CipherString ("<encType>.<part1>[|<part2>[|<part3>]]").
func ParseCipherString(raw string) (*CipherString, error) {
	dot := strings.IndexByte(raw, '.')
	if dot <= 0 || dot == len(raw)-1 {
		return nil, errors.New("invalid bitwarden cipher string format")
	}
	encType, err := strconv.Atoi(raw[:dot])
	if err != nil {
		return nil, errors.New("invalid bitwarden cipher string encryption type")
	}
	parts := strings.Split(raw[dot+1:], "|")

	cs := &CipherString{Type: encType}
	switch encType {
	case EncTypeAesCbc256B64:
		if len(parts) != 2 {
			return nil, errors.New("invalid bitwarden aes-cbc cipher string parts")
		}
		if cs.IV, err = base64.StdEncoding.DecodeString(parts[0]); err != nil {
			return nil, errors.New("invalid bitwarden cipher string iv encoding")
		}
		if cs.Ciphertext, err = base64.StdEncoding.DecodeString(parts[1]); err != nil {
			return nil, errors.New("invalid bitwarden cipher string ciphertext encoding")
		}
	case EncTypeAesCbc256HmacSha256B64:
		if len(parts) != 3 {
			return nil, errors.New("invalid bitwarden aes-cbc-hmac cipher string parts")
		}
		if cs.IV, err = base64.StdEncoding.DecodeString(parts[0]); err != nil {
			return nil, errors.New("invalid bitwarden cipher string iv encoding")
		}
		if cs.Ciphertext, err = base64.StdEncoding.DecodeString(parts[1]); err != nil {
			return nil, errors.New("invalid bitwarden cipher string ciphertext encoding")
		}
		if cs.MAC, err = base64.StdEncoding.DecodeString(parts[2]); err != nil {
			return nil, errors.New("invalid bitwarden cipher string mac encoding")
		}
	case EncTypeRsa2048OaepSha256B64, EncTypeRsa2048OaepSha1B64:
		if len(parts) != 1 {
			return nil, errors.New("invalid bitwarden rsa cipher string parts")
		}
		if cs.Ciphertext, err = base64.StdEncoding.DecodeString(parts[0]); err != nil {
			return nil, errors.New("invalid bitwarden rsa cipher string ciphertext encoding")
		}
	case EncTypeRsa2048OaepSha256HmacSha256, EncTypeRsa2048OaepSha1HmacSha256:
		if len(parts) != 2 {
			return nil, errors.New("invalid bitwarden rsa-hmac cipher string parts")
		}
		if cs.Ciphertext, err = base64.StdEncoding.DecodeString(parts[0]); err != nil {
			return nil, errors.New("invalid bitwarden rsa cipher string ciphertext encoding")
		}
		if cs.MAC, err = base64.StdEncoding.DecodeString(parts[1]); err != nil {
			return nil, errors.New("invalid bitwarden rsa cipher string mac encoding")
		}
	default:
		return nil, fmt.Errorf("unsupported bitwarden cipher encryption type %d", encType)
	}
	return cs, nil
}

// DecryptBytes decrypts a symmetric Bitwarden CipherString into plaintext bytes.
func DecryptBytes(cipherStr string, key *SymmetricKey) ([]byte, error) {
	if key == nil || len(key.EncKey) != 32 {
		return nil, errors.New("bitwarden symmetric encryption key is required")
	}
	cs, err := ParseCipherString(cipherStr)
	if err != nil {
		return nil, err
	}

	switch cs.Type {
	case EncTypeAesCbc256HmacSha256B64:
		if len(key.MacKey) == 0 {
			return nil, errors.New("bitwarden mac key is required for encType 2")
		}
		mac := hmac.New(sha256.New, key.MacKey)
		mac.Write(cs.IV)
		mac.Write(cs.Ciphertext)
		expectedMAC := mac.Sum(nil)
		if !hmac.Equal(expectedMAC, cs.MAC) {
			return nil, errors.New("bitwarden cipher string mac verification failed")
		}
	case EncTypeAesCbc256B64:
		// Legacy EncType 0 has no MAC.
	default:
		return nil, fmt.Errorf("cipher string type %d is not a symmetric encryption type", cs.Type)
	}

	if len(cs.IV) != aes.BlockSize {
		return nil, errors.New("bitwarden cipher string has invalid iv length")
	}
	if len(cs.Ciphertext) == 0 || len(cs.Ciphertext)%aes.BlockSize != 0 {
		return nil, errors.New("bitwarden cipher string has invalid ciphertext block length")
	}

	block, err := aes.NewCipher(key.EncKey)
	if err != nil {
		return nil, fmt.Errorf("init aes cipher: %w", err)
	}
	plaintext := make([]byte, len(cs.Ciphertext))
	cipher.NewCBCDecrypter(block, cs.IV).CryptBlocks(plaintext, cs.Ciphertext)

	unpadded, err := pkcs7Unpad(plaintext, aes.BlockSize)
	if err != nil {
		clear(plaintext)
		return nil, err
	}
	out := make([]byte, len(unpadded))
	copy(out, unpadded)
	clear(plaintext)
	return out, nil
}

// DecryptString decrypts a symmetric Bitwarden CipherString into a UTF-8 string.
func DecryptString(cipherStr string, key *SymmetricKey) (string, error) {
	if cipherStr == "" {
		return "", nil
	}
	b, err := DecryptBytes(cipherStr, key)
	if err != nil {
		return "", err
	}
	s := string(b)
	clear(b)
	return s, nil
}

// EncryptBytes encrypts plaintext into a Bitwarden symmetric CipherString (EncType 0 or 2).
func EncryptBytes(plaintext []byte, key *SymmetricKey, encType int) (string, error) {
	if key == nil || len(key.EncKey) != 32 {
		return "", errors.New("bitwarden symmetric encryption key is required")
	}
	if encType != EncTypeAesCbc256B64 && encType != EncTypeAesCbc256HmacSha256B64 {
		return "", fmt.Errorf("unsupported symmetric encryption type %d", encType)
	}
	if encType == EncTypeAesCbc256HmacSha256B64 && len(key.MacKey) == 0 {
		return "", errors.New("bitwarden mac key is required for encType 2")
	}

	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return "", fmt.Errorf("generate iv: %w", err)
	}

	padded := pkcs7Pad(plaintext, aes.BlockSize)
	defer clear(padded)

	block, err := aes.NewCipher(key.EncKey)
	if err != nil {
		return "", fmt.Errorf("init aes cipher: %w", err)
	}
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, padded)

	ivB64 := base64.StdEncoding.EncodeToString(iv)
	ctB64 := base64.StdEncoding.EncodeToString(ct)
	if encType == EncTypeAesCbc256B64 {
		return fmt.Sprintf("0.%s|%s", ivB64, ctB64), nil
	}

	mac := hmac.New(sha256.New, key.MacKey)
	mac.Write(iv)
	mac.Write(ct)
	macB64 := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return fmt.Sprintf("2.%s|%s|%s", ivB64, ctB64, macB64), nil
}

// ParseRSAPrivateKey parses a DER-encoded PKCS#8 (or legacy PKCS#1) RSA private key.
func ParseRSAPrivateKey(der []byte) (*rsa.PrivateKey, error) {
	if keyAny, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		rsaKey, ok := keyAny.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("bitwarden private key is not an RSA key")
		}
		return rsaKey, nil
	}
	rsaKey, err := x509.ParsePKCS1PrivateKey(der)
	if err != nil {
		return nil, errors.New("failed to parse bitwarden RSA private key")
	}
	return rsaKey, nil
}

// DecryptRSABytes decrypts an RSA-OAEP Bitwarden CipherString (typically an Organization key).
func DecryptRSABytes(cipherStr string, priv *rsa.PrivateKey) ([]byte, error) {
	if priv == nil {
		return nil, errors.New("bitwarden RSA private key is required")
	}
	cs, err := ParseCipherString(cipherStr)
	if err != nil {
		return nil, err
	}
	switch cs.Type {
	case EncTypeRsa2048OaepSha256B64, EncTypeRsa2048OaepSha256HmacSha256:
		return rsa.DecryptOAEP(sha256.New(), rand.Reader, priv, cs.Ciphertext, nil)
	case EncTypeRsa2048OaepSha1B64, EncTypeRsa2048OaepSha1HmacSha256:
		return rsa.DecryptOAEP(sha1.New(), rand.Reader, priv, cs.Ciphertext, nil)
	default:
		return nil, fmt.Errorf("cipher string type %d is not an RSA encryption type", cs.Type)
	}
}

// EncryptRSABytes encrypts plaintext into a Bitwarden RSA-OAEP CipherString (EncType 3 or 4).
func EncryptRSABytes(plaintext []byte, pub *rsa.PublicKey, encType int) (string, error) {
	if pub == nil {
		return "", errors.New("bitwarden RSA public key is required")
	}
	var (
		ct  []byte
		err error
	)
	switch encType {
	case EncTypeRsa2048OaepSha256B64:
		ct, err = rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, plaintext, nil)
	case EncTypeRsa2048OaepSha1B64:
		ct, err = rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, plaintext, nil)
	default:
		return "", fmt.Errorf("unsupported RSA encryption type %d", encType)
	}
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d.%s", encType, base64.StdEncoding.EncodeToString(ct)), nil
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padLen := blockSize - (len(data) % blockSize)
	out := make([]byte, len(data)+padLen)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(padLen)
	}
	return out
}

func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	if len(data) == 0 || len(data)%blockSize != 0 {
		return nil, errors.New("invalid pkcs7 padded length")
	}
	padLen := int(data[len(data)-1])
	if padLen == 0 || padLen > blockSize || padLen > len(data) {
		return nil, errors.New("invalid pkcs7 padding")
	}
	var diff byte
	for i := len(data) - padLen; i < len(data); i++ {
		diff |= data[i] ^ byte(padLen)
	}
	if diff != 0 {
		return nil, errors.New("invalid pkcs7 padding")
	}
	return data[:len(data)-padLen], nil
}
