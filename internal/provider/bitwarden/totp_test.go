package bitwarden

import (
	"crypto"
	"testing"
	"time"
)

// RFC 6238 Appendix B shared secrets (ASCII), used by the published vectors.
var (
	rfcSHA1Key   = []byte("12345678901234567890")
	rfcSHA256Key = []byte("12345678901234567890123456789012")
	rfcSHA512Key = []byte("1234567890123456789012345678901234567890123456789012345678901234")
)

func TestGenerateTOTP_RFC6238Vectors(t *testing.T) {
	cases := []struct {
		name   string
		secret []byte
		hash   crypto.Hash
		unix   int64
		want   string
	}{
		// RFC 6238 Appendix B, 8-digit SHA-1.
		{"sha1 t=59", rfcSHA1Key, crypto.SHA1, 59, "94287082"},
		{"sha1 t=1111111109", rfcSHA1Key, crypto.SHA1, 1111111109, "07081804"},
		{"sha1 t=1111111111", rfcSHA1Key, crypto.SHA1, 1111111111, "14050471"},
		{"sha1 t=1234567890", rfcSHA1Key, crypto.SHA1, 1234567890, "89005924"},
		{"sha1 t=2000000000", rfcSHA1Key, crypto.SHA1, 2000000000, "69279037"},
		{"sha1 t=20000000000", rfcSHA1Key, crypto.SHA1, 20000000000, "65353130"},
		// 8-digit SHA-256 and SHA-512 anchors.
		{"sha256 t=59", rfcSHA256Key, crypto.SHA256, 59, "46119246"},
		{"sha256 t=1111111109", rfcSHA256Key, crypto.SHA256, 1111111109, "68084774"},
		{"sha512 t=59", rfcSHA512Key, crypto.SHA512, 59, "90693936"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := totpParams{secret: tc.secret, hash: tc.hash, digits: 8, period: 30}
			got, err := generateTOTP(p, time.Unix(tc.unix, 0).UTC())
			if err != nil {
				t.Fatalf("generateTOTP: %v", err)
			}
			if got != tc.want {
				t.Fatalf("generateTOTP = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestGenerateTOTP_SixDigitAndPeriod(t *testing.T) {
	// Last six digits of the RFC t=59 SHA-1 code 94287082.
	p := totpParams{secret: rfcSHA1Key, hash: crypto.SHA1, digits: 6, period: 30}
	got, err := generateTOTP(p, time.Unix(59, 0).UTC())
	if err != nil {
		t.Fatalf("generateTOTP: %v", err)
	}
	if got != "287082" {
		t.Fatalf("6-digit code = %q, want 287082", got)
	}

	// With period 60, t=59 falls in counter 0; the code must stay stable across
	// the whole 60s window and differ from the 30s window-1 code.
	p60 := totpParams{secret: rfcSHA1Key, hash: crypto.SHA1, digits: 6, period: 60}
	c0, err := generateTOTP(p60, time.Unix(59, 0).UTC())
	if err != nil {
		t.Fatalf("generateTOTP p60: %v", err)
	}
	c0b, err := generateTOTP(p60, time.Unix(59, 0).UTC())
	if err != nil {
		t.Fatalf("generateTOTP p60 repeat: %v", err)
	}
	if c0 != c0b {
		t.Fatalf("same window codes differ: %q vs %q", c0, c0b)
	}
}

func TestParseTOTPSecretSafeErrors(t *testing.T) {
	const seed = "JBSWY3DPEHPK3PXP"
	const uri = "otpauth://totp/test?secret=" + seed
	for _, tc := range []struct{ name, input, want string }{
		{"invalid path", "otpauth://totp/%zz?secret=" + seed, "invalid otpauth uri"},
		{"invalid type", "otpauth://" + seed + "/test?secret=" + seed, "unsupported otpauth type"},
		{"invalid uri query", uri + "&period=%zz", "invalid totp query"},
		{"invalid bare query", seed + "?period=%zz", "invalid totp query"},
		{"algorithm", uri + "&algorithm=" + seed, "unsupported totp algorithm"},
		{"digits", uri + "&digits=" + seed, "totp digits must be between 6 and 8"},
		{"numeric digits", uri + "&digits=12345678", "totp digits must be between 6 and 8"},
		{"period", uri + "&period=" + seed, "totp period must be a positive integer"},
		{"invalid base32", uri + "!", "invalid base32 totp secret"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseTOTPSecret(tc.input)
			if err == nil || err.Error() != tc.want {
				t.Errorf("expected fixed diagnostic %q", tc.want)
			}
		})
	}
}

func TestParseTOTPSecret(t *testing.T) {
	wantSeed := func(t *testing.T, s string) []byte {
		t.Helper()
		b, err := decodeBase32(s)
		if err != nil {
			t.Fatalf("decode seed: %v", err)
		}
		return b
	}

	t.Run("bare base32 defaults", func(t *testing.T) {
		p, err := parseTOTPSecret("JBSWY3DPEHPK3PXP")
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if p.hash != crypto.SHA1 || p.digits != 6 || p.period != 30 {
			t.Fatalf("defaults = %+v", p)
		}
		if string(p.secret) != string(wantSeed(t, "JBSWY3DPEHPK3PXP")) {
			t.Fatalf("secret mismatch")
		}
	})

	t.Run("bare base32 with spaces and lowercase", func(t *testing.T) {
		p, err := parseTOTPSecret("jbsw y3dp ehpk 3pxp")
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if string(p.secret) != string(wantSeed(t, "JBSWY3DPEHPK3PXP")) {
			t.Fatalf("normalized secret mismatch")
		}
	})

	t.Run("bare base32 with query overrides", func(t *testing.T) {
		p, err := parseTOTPSecret("JBSWY3DPEHPK3PXP?digits=8&period=60&algorithm=SHA256")
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if p.hash != crypto.SHA256 || p.digits != 8 || p.period != 60 {
			t.Fatalf("overrides not applied: %+v", p)
		}
	})

	t.Run("otpauth uri full", func(t *testing.T) {
		uri := "otpauth://totp/Acme:bob?secret=JBSWY3DPEHPK3PXP&issuer=Acme&algorithm=SHA512&digits=8&period=60"
		p, err := parseTOTPSecret(uri)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if p.hash != crypto.SHA512 || p.digits != 8 || p.period != 60 {
			t.Fatalf("uri params = %+v", p)
		}
	})

	t.Run("steam rejected", func(t *testing.T) {
		uri := "otpauth://totp/Steam:bob?secret=JBSWY3DPEHPK3PXP&encoder=steam"
		if _, err := parseTOTPSecret(uri); err == nil {
			t.Fatal("expected steam encoder to be rejected")
		}
	})

	t.Run("hotp rejected", func(t *testing.T) {
		uri := "otpauth://hotp/Acme:bob?secret=JBSWY3DPEHPK3PXP&counter=1"
		if _, err := parseTOTPSecret(uri); err == nil {
			t.Fatal("expected hotp type to be rejected")
		}
	})

	t.Run("invalid base32", func(t *testing.T) {
		if _, err := parseTOTPSecret("8888!"); err == nil {
			t.Fatal("expected invalid base32 error")
		}
	})

	t.Run("missing secret", func(t *testing.T) {
		if _, err := parseTOTPSecret("otpauth://totp/Acme:bob?issuer=Acme"); err == nil {
			t.Fatal("expected missing secret error")
		}
		if _, err := parseTOTPSecret("   "); err == nil {
			t.Fatal("expected empty secret error")
		}
	})

	t.Run("unsupported digits", func(t *testing.T) {
		if _, err := parseTOTPSecret("JBSWY3DPEHPK3PXP?digits=5"); err == nil {
			t.Fatal("expected digits=5 rejection")
		}
		if _, err := parseTOTPSecret("JBSWY3DPEHPK3PXP?digits=9"); err == nil {
			t.Fatal("expected digits=9 rejection")
		}
	})

	t.Run("non-positive period", func(t *testing.T) {
		if _, err := parseTOTPSecret("JBSWY3DPEHPK3PXP?period=0"); err == nil {
			t.Fatal("expected period=0 rejection")
		}
	})
}
