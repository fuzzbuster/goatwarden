package secretinput_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/goatwarden/goatwarden/internal/secretinput"
)

func TestParseEnvQuotingCommentsAndNoExpansion(t *testing.T) {
	input := "\ufeff# comment\r\nexport SIMPLE = raw # comment\r\nHASH=a#b\nSINGLE='literal $HOME # text'\nDOUBLE=\"line\\n\\t\\\"quoted\\\" \\$HOME\" # comment\nMULTI='one\ntwo'\nSPACES=\"  \"\n"
	entries, err := secretinput.Parse([]byte(input), "env", "prod/billing")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"raw", "a#b", "literal $HOME # text", "line\n\t\"quoted\" $HOME", "one\ntwo", "  "}
	keys := []string{"SIMPLE", "HASH", "SINGLE", "DOUBLE", "MULTI", "SPACES"}
	if len(entries) != len(want) {
		t.Fatalf("entry count = %d", len(entries))
	}
	for i, entry := range entries {
		if entry.SecretRef != "prod/billing/"+keys[i] || entry.Kind != "secret" || entry.Value != want[i] || entry.ExpectedVersion != nil {
			t.Fatalf("unexpected entry %d", i)
		}
	}
}

func TestParseJSONPreservesVersionsAndValues(t *testing.T) {
	entries, err := secretinput.Parse([]byte(`{"Entries":[{"Secret_Ref":"prod/A","kind":"secret","VaLuE":"  密钥🔐\t\n"},{"secret_ref":"prod/B","kind":"totp","value":"BASE32","expected_version":0},{"secret_ref":"prod/C","kind":"secret","value":"c","expected_version":7}]}`), "json", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 || entries[0].Value != "  密钥🔐\t\n" || entries[0].ExpectedVersion != nil || entries[1].ExpectedVersion == nil || *entries[1].ExpectedVersion != 0 || entries[2].ExpectedVersion == nil || *entries[2].ExpectedVersion != 7 {
		t.Fatal("values or expected versions were changed")
	}
}

func TestParseRejectsMalformedInputsWithoutEchoingSecrets(t *testing.T) {
	const secret = "sentinel-secret-DO-NOT-PRINT"
	cases := []struct{ name, format, namespace, input string }{
		{"malformed JSON", "json", "", `{"entries":["` + secret + `"`},
		{"unknown field", "json", "", `{"entries":[],"` + secret + `":true}`},
		{"duplicate field", "json", "", `{"entries":[],"entries":["` + secret + `"]}`},
		{"case-colliding envelope fields", "json", "", `{"entries":[],"Entries":[{"secret_ref":"prod/A","kind":"secret","value":"` + secret + `"}]}`},
		{"case-colliding entry fields", "json", "", `{"entries":[{"secret_ref":"prod/A","kind":"secret","value":"` + secret + `","Val\u0075e":"other"}]}`},
		{"Unicode-folded entry fields", "json", "", `{"entries":[{"secret_ref":"prod/A","kind":"secret","value":"` + secret + `","expected_version":1,"expected_ver\u017fion":0}]}`},
		{"duplicate refs", "json", "", `{"entries":[{"secret_ref":"prod/A","kind":"secret","value":"` + secret + `"},{"secret_ref":"prod/A","kind":"secret","value":"b"}]}`},
		{"empty value", "json", "", `{"entries":[{"secret_ref":"prod/A","kind":"secret","value":""}]}`},
		{"empty batch", "json", "", `{"entries":[]}`},
		{"negative version", "json", "", `{"entries":[{"secret_ref":"prod/A","kind":"secret","value":"` + secret + `","expected_version":-1}]}`},
		{"trailing JSON", "json", "", `{"entries":[]} {}`},
		{"invalid kind", "json", "", `{"entries":[{"secret_ref":"prod/A","kind":"` + secret + `","value":"a"}]}`},
		{"invalid ref", "json", "", `{"entries":[{"secret_ref":"` + secret + `","kind":"secret","value":"a"}]}`},
		{"env namespace missing", "env", "", "A=" + secret},
		{"env duplicate", "env", "prod", "A=" + secret + "\nA=b"},
		{"env empty", "env", "prod", "A= # comment"},
		{"env invalid key", "env", "prod", "1" + secret + "=a"},
		{"env unterminated", "env", "prod", "A=\"" + secret},
		{"env bad tail", "env", "prod", "A='a' " + secret},
		{"unknown format", secret, "", secret},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entries, err := secretinput.Parse([]byte(tc.input), tc.format, tc.namespace)
			if err == nil || entries != nil {
				t.Fatal("expected rejected input")
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatal("error leaked secret input")
			}
		})
	}
}

type failingReader struct{}

func (failingReader) Read([]byte) (int, error) { return 0, errors.New("secret-reader-error") }

func TestReadBoundsAndSafeErrors(t *testing.T) {
	data, err := secretinput.Read(strings.NewReader(strings.Repeat("x", secretinput.MaxBytes)))
	if err != nil || len(data) != secretinput.MaxBytes {
		t.Fatal("maximum input rejected")
	}
	if data, err := secretinput.Read(strings.NewReader(strings.Repeat("x", secretinput.MaxBytes+1))); err == nil || data != nil {
		t.Fatal("oversized input accepted")
	}
	if _, err := secretinput.Read(failingReader{}); err == nil || strings.Contains(err.Error(), "secret-reader-error") {
		t.Fatal("reader error was not redacted")
	}
	if _, err := secretinput.Parse([]byte(strings.Repeat("x", secretinput.MaxBytes+1)), "env", "prod"); err == nil {
		t.Fatal("oversized direct parse accepted")
	}
}

func TestParseRejectsDeepJSONAndProviderInvalidReferences(t *testing.T) {
	deep := []byte(strings.Repeat("[", 32) + "\"secret-nesting-sentinel\"" + strings.Repeat("]", 32))
	if _, err := secretinput.Parse(deep, "json", ""); err == nil || strings.Contains(err.Error(), "secret-nesting-sentinel") {
		t.Fatal("deep JSON was accepted or leaked input")
	}
	for _, ref := range []string{"prod/INVALID%KEY", "prod/键", strings.Repeat("n", 256) + "/KEY"} {
		data, err := json.Marshal(map[string]any{"entries": []any{map[string]any{"secret_ref": ref, "kind": "secret", "value": "secret-ref-sentinel"}}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := secretinput.Parse(data, "json", ""); err == nil || strings.Contains(err.Error(), ref) || strings.Contains(err.Error(), "secret-ref-sentinel") {
			t.Fatal("provider-invalid reference was accepted or leaked input")
		}
	}
	if _, err := secretinput.Parse([]byte("KEY=value"), "env", "bad%namespace"); err == nil {
		t.Fatal("provider-invalid namespace was accepted")
	}
}
