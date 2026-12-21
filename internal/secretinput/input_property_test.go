package secretinput

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func FuzzJSONSecretInputRejectsAmbiguousFields(f *testing.F) {
	f.Add(uint8(0), " test-Synthetic_Secret ")
	f.Add(uint8(31), "test-Synthetic_Secret")
	f.Fuzz(func(t *testing.T, upper uint8, value string) {
		if len(value) > 1024 {
			t.Skip()
		}
		const marker = "generated-secret-value:\n"
		raw, _ := json.Marshal(marker + value)
		key := []byte("value")
		for i := range key {
			if upper&(1<<i) != 0 {
				key[i] -= 'a' - 'A'
			}
		}
		valid := []byte(fmt.Sprintf(`{"entries":[{"secret_ref":"prod/KEY","kind":"secret","%s":%s}]}`, key, raw))
		entries, err := Parse(valid, "json", "")
		var expected string
		_ = json.Unmarshal(raw, &expected)
		if err != nil || len(entries) != 1 || entries[0].Value != expected {
			t.Fatalf("valid encoded value was altered, error=%v", err)
		}
		dup := []byte(fmt.Sprintf(`{"entries":[{"secret_ref":"prod/KEY","kind":"secret","value":"different","%s":%s}]}`, key, raw))
		invalid := append([]byte(`{"entries":[{"secret_ref":"prod/KEY","kind":"secret","value":"generated-secret-value`), 0xff)
		invalid = append(invalid, []byte(`"}]}`)...)
		for _, payload := range [][]byte{dup, invalid} {
			if _, err := Parse(payload, "json", ""); err == nil || strings.Contains(err.Error(), "generated-secret-value") {
				t.Fatal("ambiguous or invalid UTF-8 input was accepted or reflected in the error")
			}
		}
	})
}
