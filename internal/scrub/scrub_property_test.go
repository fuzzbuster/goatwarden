package scrub

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"
)

func FuzzScrubberStreamPartitions(f *testing.F) {
	f.Add("Ab c/De-a", "Ab c/De-a-extra", "prefix", uint8(1))
	f.Add("こんにちは秘密", "こんにちは秘密+", "", uint8(13))
	f.Add("secret-shorter", "secret", "secret-shorter", uint8(7))
	f.Fuzz(func(t *testing.T, a, b, noise string, chunk uint8) {
		if len(a)+len(b)+len(noise) > 500 {
			t.Skip()
		}
		var patterns []string
		for _, secret := range []string{a, b} {
			if utf8.RuneCountInString(secret) < MinSecretLength {
				continue
			}
			patterns = append(patterns, secret, url.QueryEscape(secret), url.PathEscape(secret))
			for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
				patterns = append(patterns, encoding.EncodeToString([]byte(secret)))
			}
		}
		input := noise + strings.Join(patterns, "|") + noise + a + b + a
		var expected strings.Builder
		for i := 0; i < len(input); {
			longest := 0
			for _, pattern := range patterns {
				if strings.HasPrefix(input[i:], pattern) {
					longest = max(longest, len(pattern))
				}
			}
			if longest != 0 {
				expected.WriteString(Redacted)
				i += longest
			} else {
				expected.WriteByte(input[i])
				i++
			}
		}
		var observed bytes.Buffer
		writer := NewWriter(&observed, []string{a, b})
		for i := 0; i < len(input); {
			end := min(len(input), i+1+int(chunk))
			written, err := fmt.Fprint(writer, input[i:end])
			if err != nil || written != end-i {
				t.Fatalf("stream write %d..%d failed: %v", i, end, err)
			}
			i = end
		}
		if err := writer.Close(); err != nil || observed.String() != expected.String() {
			t.Fatalf("stream output differs from leftmost longest reference, error=%v", err)
		}
	})
}
