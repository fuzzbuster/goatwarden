package bitwarden

import (
	"crypto"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	defaultTOTPPeriod = 30
	defaultTOTPDigits = 6
)

// totpParams is the provider-internal, parsed TOTP configuration. The raw
// secret bytes never leave the bitwarden package and are cleared by the caller
// immediately after a code is generated.
type totpParams struct {
	secret []byte
	hash   crypto.Hash
	digits int
	period int64
}

// parseTOTPSecret decodes a Bitwarden authenticator key. Bitwarden stores either
// a full otpauth://totp URI or a bare base32 secret, optionally followed by
// ?period/digits/algorithm overrides. Steam encoders are rejected rather than
// partially supported.
func parseTOTPSecret(raw string) (totpParams, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return totpParams{}, errors.New("empty totp secret")
	}
	secret, query, _ := strings.Cut(raw, "?")
	scheme, _, hasScheme := strings.Cut(raw, "://")
	isURI := hasScheme && strings.EqualFold(scheme, "otpauth")
	if isURI {
		u, err := url.Parse(raw)
		if err != nil {
			return totpParams{}, errors.New("invalid otpauth uri")
		}
		if !strings.EqualFold(u.Host, "totp") {
			return totpParams{}, errors.New("unsupported otpauth type")
		}
		query = u.RawQuery
	}

	q, err := url.ParseQuery(query)
	if err != nil {
		return totpParams{}, errors.New("invalid totp query")
	}
	if isURI {
		secret = q.Get("secret")
	}
	if strings.EqualFold(q.Get("encoder"), "steam") {
		return totpParams{}, errors.New("steam totp encoder is not supported")
	}

	alg, err := parseTOTPAlgorithm(q.Get("algorithm"))
	if err != nil {
		return totpParams{}, err
	}
	digits := defaultTOTPDigits
	if d := strings.TrimSpace(q.Get("digits")); d != "" {
		digits, err = strconv.Atoi(d)
		if err != nil || digits < 6 || digits > 8 {
			return totpParams{}, errors.New("totp digits must be between 6 and 8")
		}
	}
	period := int64(defaultTOTPPeriod)
	if p := strings.TrimSpace(q.Get("period")); p != "" {
		period, err = strconv.ParseInt(p, 10, 64)
		if err != nil || period <= 0 {
			return totpParams{}, errors.New("totp period must be a positive integer")
		}
	}
	key, err := decodeBase32(secret)
	if err != nil {
		return totpParams{}, err
	}
	return totpParams{secret: key, hash: alg, digits: digits, period: period}, nil
}

func decodeBase32(s string) ([]byte, error) {
	normalized := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(s), " ", ""))
	if normalized == "" {
		return nil, errors.New("empty base32 totp secret")
	}
	encoding := base32.StdEncoding.WithPadding(base32.NoPadding)
	if strings.HasSuffix(normalized, "=") {
		encoding = base32.StdEncoding
	}
	decoded, err := encoding.DecodeString(normalized)
	if err != nil || len(decoded) == 0 {
		clear(decoded)
		return nil, errors.New("invalid base32 totp secret")
	}
	return decoded, nil
}

func parseTOTPAlgorithm(raw string) (crypto.Hash, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", "SHA1", "SHA-1":
		return crypto.SHA1, nil
	case "SHA256", "SHA-256":
		return crypto.SHA256, nil
	case "SHA512", "SHA-512":
		return crypto.SHA512, nil
	default:
		return 0, errors.New("unsupported totp algorithm")
	}
}

func totpHashFunc(h crypto.Hash) (func() hash.Hash, error) {
	switch h {
	case crypto.SHA1:
		return sha1.New, nil
	case crypto.SHA256:
		return sha256.New, nil
	case crypto.SHA512:
		return sha512.New, nil
	default:
		return nil, fmt.Errorf("unsupported totp hash %d", h)
	}
}

// generateTOTP computes the RFC 6238 time-based one-time password for the given
// instant. It is pure: the same params and time always yield the same code.
func generateTOTP(p totpParams, now time.Time) (string, error) {
	if len(p.secret) == 0 {
		return "", errors.New("totp secret is empty")
	}
	if p.period <= 0 {
		return "", errors.New("totp period must be positive")
	}
	if p.digits < 6 || p.digits > 8 {
		return "", fmt.Errorf("unsupported totp digits %d", p.digits)
	}
	newHash, err := totpHashFunc(p.hash)
	if err != nil {
		return "", err
	}

	counter := uint64(now.Unix()) / uint64(p.period)
	var counterBuf [8]byte
	binary.BigEndian.PutUint64(counterBuf[:], counter)

	mac := hmac.New(newHash, p.secret)
	mac.Write(counterBuf[:])
	sum := mac.Sum(nil)

	offset := int(sum[len(sum)-1] & 0x0f)
	value := (int(sum[offset]&0x7f) << 24) |
		(int(sum[offset+1]&0xff) << 16) |
		(int(sum[offset+2]&0xff) << 8) |
		(int(sum[offset+3]) & 0xff)

	mod := 1
	for i := 0; i < p.digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", p.digits, value%mod), nil
}
