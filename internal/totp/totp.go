// Package totp parses authenticator keys and generates RFC 6238 codes.
package totp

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
	defaultPeriod = 30
	defaultDigits = 6
)

var lastRFC3339Second = time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC).Unix()

// Params holds a parsed authenticator key and its TOTP configuration. Call Clear
// after its last use. Copies of Params share the decoded key bytes.
type Params struct {
	secret []byte
	hash   crypto.Hash
	digits int
	period int64
}

// Parse accepts an otpauth://totp URI or a bare Base32 authenticator key, with
// optional period, digits, and algorithm query parameters.
func Parse(raw string) (Params, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Params{}, errors.New("empty totp secret")
	}
	secret, query, _ := strings.Cut(raw, "?")
	scheme, _, hasScheme := strings.Cut(raw, "://")
	isURI := hasScheme && strings.EqualFold(scheme, "otpauth")
	if isURI {
		u, err := url.Parse(raw)
		if err != nil {
			return Params{}, errors.New("invalid otpauth uri")
		}
		if !strings.EqualFold(u.Host, "totp") {
			return Params{}, errors.New("unsupported otpauth type")
		}
		query = u.RawQuery
	}

	q, err := url.ParseQuery(query)
	if err != nil {
		return Params{}, errors.New("invalid totp query")
	}
	if isURI {
		secret = q.Get("secret")
	}
	if strings.EqualFold(q.Get("encoder"), "steam") {
		return Params{}, errors.New("steam totp encoder is not supported")
	}

	alg, err := parseAlgorithm(q.Get("algorithm"))
	if err != nil {
		return Params{}, err
	}
	digits := defaultDigits
	if d := strings.TrimSpace(q.Get("digits")); d != "" {
		digits, err = strconv.Atoi(d)
		if err != nil || digits < 6 || digits > 8 {
			return Params{}, errors.New("totp digits must be between 6 and 8")
		}
	}
	period := int64(defaultPeriod)
	if p := strings.TrimSpace(q.Get("period")); p != "" {
		period, err = strconv.ParseInt(p, 10, 64)
		if err != nil || period <= 0 {
			return Params{}, errors.New("totp period must be a positive integer")
		}
	}
	key, err := decodeBase32(secret)
	if err != nil {
		return Params{}, err
	}
	return Params{secret: key, hash: alg, digits: digits, period: period}, nil
}

// Clear overwrites the decoded authenticator key and resets the configuration.
func (p *Params) Clear() {
	clear(p.secret)
	*p = Params{}
}

// ValidUntil returns the exclusive end of the code's period. It returns zero
// for empty parameters, times before the Unix epoch, or an expiry outside RFC 3339.
func (p Params) ValidUntil(now time.Time) time.Time {
	seconds := now.Unix()
	if len(p.secret) == 0 || p.period <= 0 || seconds < 0 {
		return time.Time{}
	}
	remaining := p.period - seconds%p.period
	if remaining > lastRFC3339Second-seconds {
		return time.Time{}
	}
	return time.Unix(seconds+remaining, 0).UTC()
}

// Validate checks an authenticator key and its current expiry without retaining the key.
func Validate(raw string, now time.Time) error {
	p, err := Parse(raw)
	if err != nil {
		return err
	}
	defer p.Clear()
	if p.ValidUntil(now).IsZero() {
		return errors.New("totp expiry is outside the supported time range")
	}
	return nil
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

func parseAlgorithm(raw string) (crypto.Hash, error) {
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

func hashFunc(h crypto.Hash) (func() hash.Hash, error) {
	switch h {
	case crypto.SHA1:
		return sha1.New, nil
	case crypto.SHA256:
		return sha256.New, nil
	case crypto.SHA512:
		return sha512.New, nil
	default:
		return nil, errors.New("unsupported totp hash")
	}
}

// Generate computes the RFC 6238 code for the given instant.
func Generate(p Params, now time.Time) (string, error) {
	if len(p.secret) == 0 {
		return "", errors.New("totp secret is empty")
	}
	if p.period <= 0 {
		return "", errors.New("totp period must be positive")
	}
	if p.digits < 6 || p.digits > 8 {
		return "", errors.New("unsupported totp digits")
	}
	if now.Unix() < 0 {
		return "", errors.New("totp time must not be before unix epoch")
	}
	newHash, err := hashFunc(p.hash)
	if err != nil {
		return "", err
	}

	counter := uint64(now.Unix()) / uint64(p.period)
	var counterBuf [8]byte
	binary.BigEndian.PutUint64(counterBuf[:], counter)

	mac := hmac.New(newHash, p.secret)
	mac.Write(counterBuf[:])
	sum := mac.Sum(nil)
	defer clear(sum)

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
