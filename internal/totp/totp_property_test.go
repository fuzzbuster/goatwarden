package totp

import (
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"
)

func FuzzTOTPExpiryBounds(f *testing.F) {
	f.Add(int64(0), int64(30), uint8(0))
	f.Add(lastRFC3339Second-60, int64(60), uint8(1))
	f.Add(lastRFC3339Second-1, int64(30), uint8(2))
	f.Add(int64(1), int64(1<<63-1), uint8(2))
	f.Add(int64(-1), int64(30), uint8(2))
	f.Fuzz(func(t *testing.T, seconds, period int64, algorithm uint8) {
		if period <= 0 || seconds > lastRFC3339Second+1 {
			t.Skip()
		}
		alg := []string{"SHA1", "SHA256", "SHA512"}[algorithm%3]
		digits := 6 + int(algorithm%3)
		raw := fmt.Sprintf("JBSWY3DPEHPK3PXP?period=%d&digits=%d&algorithm=%s", period, digits, alg)
		params, err := Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		defer params.Clear()

		now := time.Unix(seconds, 900_000_000).UTC()
		endSec := big.NewInt(seconds)
		divisor := big.NewInt(period)
		endSec.Div(endSec, divisor).Add(endSec, big.NewInt(1)).Mul(endSec, divisor)
		expiry := params.ValidUntil(now)
		if seconds < 0 || endSec.Cmp(big.NewInt(lastRFC3339Second)) > 0 {
			if !expiry.IsZero() || Validate(raw, now) == nil {
				t.Fatal("TOTP expiry outside the supported range was accepted")
			}
			return
		}
		if !expiry.Equal(time.Unix(endSec.Int64(), 0)) || Validate(raw, now) != nil {
			t.Fatalf("expiry=%v, expected epoch seconds %s", expiry, endSec)
		}
		code, err := Generate(params, now)
		last, lastErr := Generate(params, expiry.Add(-time.Nanosecond))
		if err != nil || lastErr != nil || code != last || len(code) != digits || strings.Trim(code, "0123456789") != "" {
			t.Fatal("TOTP must remain numeric and constant within its period")
		}
	})
}
