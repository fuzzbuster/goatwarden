package totp_test

import (
	"encoding/base32"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/totp"
)

const rfcSHA1Seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

func TestGenerateRFC6238Vectors(t *testing.T) {
	keys := []struct {
		algorithm, key string
	}{
		{"SHA1", "12345678901234567890"},
		{"SHA256", "12345678901234567890123456789012"},
		{"SHA512", "1234567890123456789012345678901234567890123456789012345678901234"},
	}
	// RFC 6238 Appendix B, in SHA-1, SHA-256, SHA-512 order.
	vectors := []struct {
		unix int64
		want [3]string
	}{
		{59, [3]string{"94287082", "46119246", "90693936"}},
		{1111111109, [3]string{"07081804", "68084774", "25091201"}},
		{1111111111, [3]string{"14050471", "67062674", "99943326"}},
		{1234567890, [3]string{"89005924", "91819424", "93441116"}},
		{2000000000, [3]string{"69279037", "90698825", "38618901"}},
		{20000000000, [3]string{"65353130", "77737706", "47863826"}},
	}
	for i, key := range keys {
		for _, vector := range vectors {
			t.Run(key.algorithm+"/"+strconv.FormatInt(vector.unix, 10), func(t *testing.T) {
				seed := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(key.key))
				params, err := totp.Parse(seed + "?digits=8&algorithm=" + key.algorithm)
				if err != nil {
					t.Fatal(err)
				}
				defer params.Clear()
				got, err := totp.Generate(params, time.Unix(vector.unix, 0))
				if err != nil || got != vector.want[i] {
					t.Fatalf("Generate = %q, %v; want %q", got, err, vector.want[i])
				}
			})
		}
	}
}

func TestGenerateDigits(t *testing.T) {
	for _, tc := range []struct {
		digits, want string
	}{
		{"", "287082"},
		{"6", "287082"},
		{"7", "4287082"},
		{"8", "94287082"},
	} {
		t.Run("digits="+tc.digits, func(t *testing.T) {
			params, err := totp.Parse(rfcSHA1Seed + "?digits=" + tc.digits)
			if err != nil {
				t.Fatal(err)
			}
			defer params.Clear()
			got, err := totp.Generate(params, time.Unix(59, 0))
			if err != nil || got != tc.want {
				t.Fatalf("Generate = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestSixtySecondPeriod(t *testing.T) {
	params, err := totp.Parse(rfcSHA1Seed + "?period=60")
	if err != nil {
		t.Fatal(err)
	}
	defer params.Clear()
	for _, tc := range []struct {
		unix, nanos, until int64
		want               string
	}{
		{0, 0, 60, "755224"},
		{30, 0, 60, "755224"},
		{59, 999999999, 60, "755224"},
		{60, 0, 120, "287082"},
		{119, 999999999, 120, "287082"},
		{120, 0, 180, "359152"},
	} {
		t.Run(strconv.FormatInt(tc.unix, 10), func(t *testing.T) {
			now := time.Unix(tc.unix, tc.nanos)
			got, err := totp.Generate(params, now)
			if err != nil || got != tc.want {
				t.Fatalf("Generate = %q, %v; want %q", got, err, tc.want)
			}
			if got := params.ValidUntil(now); !got.Equal(time.Unix(tc.until, 0)) {
				t.Fatalf("ValidUntil = %v, want Unix %d", got, tc.until)
			}
		})
	}
}

func TestParseOptions(t *testing.T) {
	sha256Seed := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890123456789012"))
	sha512Seed := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("1234567890123456789012345678901234567890123456789012345678901234"))
	for _, tc := range []struct {
		name, raw, want string
		until           int64
	}{
		{"bare defaults", rfcSHA1Seed, "287082", 60},
		{"spaces and lowercase", "  gezd gnbv gy3t qojq gezd gnbv gy3t qojq  ", "287082", 60},
		{"bare options", sha256Seed + "?digits=8&period=30&algorithm=SHA256", "46119246", 60},
		{"full uri", "otpauth://totp/Acme:bob?secret=" + sha512Seed + "&issuer=Acme&algorithm=SHA512&digits=8&period=30", "90693936", 60},
		{"case and algorithm alias", "OTPAUTH://TOTP/test?secret=" + rfcSHA1Seed + "&algorithm=sha-1", "287082", 60},
		{"sha256 alias", sha256Seed + "?digits=8&algorithm=SHA-256", "46119246", 60},
		{"sha512 alias", sha512Seed + "?digits=8&algorithm=SHA-512", "90693936", 60},
		{"uri sixty seconds", "otpauth://totp/test?secret=" + rfcSHA1Seed + "&period=60", "755224", 60},
	} {
		t.Run(tc.name, func(t *testing.T) {
			params, err := totp.Parse(tc.raw)
			if err != nil {
				t.Fatal(err)
			}
			defer params.Clear()
			now := time.Unix(59, 0)
			got, err := totp.Generate(params, now)
			if err != nil || got != tc.want {
				t.Fatalf("Generate = %q, %v; want %q", got, err, tc.want)
			}
			if got := params.ValidUntil(now); !got.Equal(time.Unix(tc.until, 0)) {
				t.Fatalf("ValidUntil = %v, want Unix %d", got, tc.until)
			}
			if err := totp.Validate(tc.raw, now); err != nil {
				t.Fatalf("Validate: %v", err)
			}
		})
	}
}

func TestParsePaddedBase32(t *testing.T) {
	padded := base32.StdEncoding.EncodeToString([]byte("1234567890123456789"))
	plain, err := totp.Parse(strings.TrimRight(padded, "="))
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Clear()
	params, err := totp.Parse(padded)
	if err != nil {
		t.Fatal(err)
	}
	defer params.Clear()
	now := time.Unix(59, 0)
	want, err := totp.Generate(plain, now)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := totp.Generate(params, now); err != nil || got != want {
		t.Fatalf("padded Generate = %q, %v; want %q", got, err, want)
	}
}

func TestParseSafeErrors(t *testing.T) {
	const seed = "JBSWY3DPEHPK3PXP"
	const uri = "otpauth://totp/test?secret=" + seed
	for _, tc := range []struct{ name, input, want string }{
		{"empty", "   ", "empty totp secret"},
		{"missing uri secret", "otpauth://totp/test?issuer=Acme", "empty base32 totp secret"},
		{"invalid path", "otpauth://totp/%zz?secret=" + seed, "invalid otpauth uri"},
		{"invalid type", "otpauth://" + seed + "/test?secret=" + seed, "unsupported otpauth type"},
		{"hotp", "otpauth://hotp/test?secret=" + seed + "&counter=1", "unsupported otpauth type"},
		{"steam", uri + "&encoder=Steam", "steam totp encoder is not supported"},
		{"invalid uri query", uri + "&period=%zz", "invalid totp query"},
		{"invalid bare query", seed + "?period=%zz", "invalid totp query"},
		{"query separator", seed + "?period=30;digits=6", "invalid totp query"},
		{"algorithm", uri + "&algorithm=" + seed, "unsupported totp algorithm"},
		{"digits", uri + "&digits=" + seed, "totp digits must be between 6 and 8"},
		{"numeric digits", uri + "&digits=12345678", "totp digits must be between 6 and 8"},
		{"short digits", uri + "&digits=5", "totp digits must be between 6 and 8"},
		{"long digits", uri + "&digits=9", "totp digits must be between 6 and 8"},
		{"period", uri + "&period=" + seed, "totp period must be a positive integer"},
		{"zero period", uri + "&period=0", "totp period must be a positive integer"},
		{"negative period", uri + "&period=-1", "totp period must be a positive integer"},
		{"overflowing period", uri + "&period=9223372036854775808", "totp period must be a positive integer"},
		{"invalid base32", uri + "!", "invalid base32 totp secret"},
		{"invalid bare base32", "8888!", "invalid base32 totp secret"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := totp.Parse(tc.input)
			if err == nil || err.Error() != tc.want {
				t.Fatalf("Parse error = %v, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), seed) || strings.Contains(err.Error(), tc.input) {
				t.Fatal("Parse error contains authenticator input")
			}
			if err := totp.Validate(tc.input, time.Unix(59, 0)); err == nil || err.Error() != tc.want {
				t.Fatalf("Validate error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestClearAndEmptyParams(t *testing.T) {
	params, err := totp.Parse(rfcSHA1Seed)
	if err != nil {
		t.Fatal(err)
	}
	params.Clear()
	params.Clear()
	for _, tc := range []struct {
		name   string
		params totp.Params
	}{
		{"cleared", params},
		{"zero", totp.Params{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := totp.Generate(tc.params, time.Unix(59, 0)); got != "" || err == nil || err.Error() != "totp secret is empty" {
				t.Fatalf("Generate = %q, %v; want empty code and fixed error", got, err)
			}
			if got := tc.params.ValidUntil(time.Unix(59, 0)); !got.IsZero() {
				t.Fatalf("ValidUntil = %v, want zero", got)
			}
		})
	}
}

func TestTimeBounds(t *testing.T) {
	params, err := totp.Parse(rfcSHA1Seed)
	if err != nil {
		t.Fatal(err)
	}
	defer params.Clear()
	now := time.Unix(-1, 0)
	if got, err := totp.Generate(params, now); got != "" || err == nil || err.Error() != "totp time must not be before unix epoch" {
		t.Fatalf("Generate = %q, %v; want empty code and fixed time error", got, err)
	}
	if got := params.ValidUntil(now); !got.IsZero() {
		t.Fatalf("ValidUntil = %v, want zero", got)
	}
	if got := params.ValidUntil(time.Unix(9223372036854775800, 0)); !got.IsZero() {
		t.Fatalf("overflowing ValidUntil = %v, want zero", got)
	}
}

func TestValidUntilRFC3339Range(t *testing.T) {
	lastSecond := time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC)
	for _, tc := range []struct {
		name, period string
		now, want    time.Time
	}{
		{"last valid second", "1", lastSecond.Add(-time.Second), lastSecond},
		{"next second outside range", "1", lastSecond, time.Time{}},
		{"period outside range", "300000000000", time.Unix(59, 0), time.Time{}},
		{"maximum parsed period", "9223372036854775807", time.Unix(59, 0), time.Time{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			params, err := totp.Parse(rfcSHA1Seed + "?period=" + tc.period)
			if err != nil {
				t.Fatal(err)
			}
			defer params.Clear()
			if got := params.ValidUntil(tc.now); !got.Equal(tc.want) {
				t.Fatalf("ValidUntil = %v, want %v", got, tc.want)
			}
		})
	}
}
