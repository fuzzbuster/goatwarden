package secretinput

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/provider/local"
)

const MaxBytes = 1 << 20

var errInvalidUTF8 = errors.New("secret input must be UTF-8")

// Read bounds secret input and never includes reader errors or input in errors.
func Read(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxBytes+1))
	if err != nil {
		clear(data)
		return nil, errors.New("could not read secret input")
	}
	if len(data) > MaxBytes {
		clear(data)
		return nil, errors.New("secret input exceeds 1 MiB")
	}
	return data, nil
}

// Parse accepts JSON {"entries":[...]} or dotenv input without variable expansion.
// Omitted expected_version is an upsert; values are preserved, including whitespace.
func Parse(data []byte, format, namespace string) ([]local.Entry, error) {
	if len(data) > MaxBytes {
		return nil, errors.New("secret input exceeds 1 MiB")
	}
	if format != "json" && !utf8.Valid(data) {
		return nil, errInvalidUTF8
	}
	var entries []local.Entry
	var err error
	switch format {
	case "json":
		var payload struct {
			Entries []local.Entry `json:"entries"`
		}
		if err := DecodeJSON(data, &payload); err != nil {
			return nil, err
		}
		entries = payload.Entries
	case "env":
		if !local.SafeRef(provider.FormatSecretRef(namespace, "__IMPORT__")) {
			return nil, errors.New("a valid namespace is required for env imports")
		}
		entries, err = parseEnv(string(data), namespace)
		if err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("format must be json or env")
	}
	if len(entries) == 0 {
		return nil, errors.New("secret import must contain at least one entry")
	}
	seen := make(map[string]struct{}, len(entries))
	for i, entry := range entries {
		if !local.SafeRef(entry.SecretRef) {
			return nil, fmt.Errorf("invalid secret reference at entry %d", i+1)
		}
		if entry.Kind != local.KindSecret && entry.Kind != local.KindTOTP {
			return nil, fmt.Errorf("kind must be secret or totp at entry %d", i+1)
		}
		if entry.Value == "" {
			return nil, fmt.Errorf("empty secret value at entry %d", i+1)
		}
		if entry.ExpectedVersion != nil && *entry.ExpectedVersion < 0 {
			return nil, fmt.Errorf("expected version must be nonnegative at entry %d", i+1)
		}
		if _, exists := seen[entry.SecretRef]; exists {
			return nil, errors.New("duplicate secret reference in import")
		}
		seen[entry.SecretRef] = struct{}{}
	}
	return entries, nil
}

// DecodeJSON decodes a single value from size-checked input. It rejects invalid
// UTF-8, unknown struct fields and duplicate keys under encoding/json's case folding.
func DecodeJSON(data []byte, dst any) error {
	if !utf8.Valid(data) {
		return errInvalidUTF8
	}
	if err := jsonObjectKeys(json.NewDecoder(bytes.NewReader(data)), 0); err != nil {
		return errors.New("invalid JSON secret import or duplicate object key")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("invalid JSON secret import")
	}
	return nil
}

func jsonObjectKeys(dec *json.Decoder, depth int) error {
	if depth > 16 {
		return errors.New("JSON nesting exceeds limit")
	}
	token, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	if delim == '{' {
		seen := map[string]struct{}{}
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok {
				return errors.New("invalid object key")
			}
			name = strings.Map(foldJSONRune, name)
			if _, exists := seen[name]; exists {
				return errors.New("duplicate object key")
			}
			seen[name] = struct{}{}
			if err := jsonObjectKeys(dec, depth+1); err != nil {
				return err
			}
		}
	} else if delim == '[' {
		for dec.More() {
			if err := jsonObjectKeys(dec, depth+1); err != nil {
				return err
			}
		}
	} else {
		return errors.New("invalid JSON delimiter")
	}
	_, err = dec.Token()
	return err
}

func foldJSONRune(r rune) rune {
	for {
		next := unicode.SimpleFold(r)
		if next <= r {
			return next
		}
		r = next
	}
}

func parseEnv(input, namespace string) ([]local.Entry, error) {
	input = strings.TrimPrefix(input, "\ufeff")
	var entries []local.Entry
	for len(input) > 0 {
		input = strings.TrimLeft(input, " \t\r\n")
		if input == "" {
			break
		}
		if input[0] == '#' {
			_, input, _ = strings.Cut(input, "\n")
			continue
		}
		if strings.HasPrefix(input, "export ") || strings.HasPrefix(input, "export\t") {
			input = strings.TrimLeft(input[6:], " \t")
		}
		idx := strings.IndexAny(input, "=\r\n")
		if idx < 1 || input[idx] != '=' {
			return nil, errors.New("invalid env assignment")
		}
		key := strings.TrimSpace(input[:idx])
		if !envKey(key) {
			return nil, errors.New("invalid env key")
		}
		input = strings.TrimLeft(input[idx+1:], " \t")
		var value string
		if input != "" && (input[0] == '\'' || input[0] == '"') {
			var err error
			value, input, err = quotedEnv(input)
			if err != nil {
				return nil, err
			}
			tail, rest, _ := strings.Cut(input, "\n")
			tail = strings.TrimSpace(tail)
			if tail != "" && !strings.HasPrefix(tail, "#") {
				return nil, errors.New("invalid text after quoted env value")
			}
			input = rest
		} else {
			value, input, _ = strings.Cut(input, "\n")
			for i := range len(value) {
				if value[i] == '#' && (i == 0 || value[i-1] == ' ' || value[i-1] == '\t') {
					value = value[:i]
					break
				}
			}
			value = strings.TrimSpace(value)
		}
		entries = append(entries, local.Entry{SecretRef: provider.FormatSecretRef(namespace, key), Kind: local.KindSecret, Value: value})
	}
	return entries, nil
}

func envKey(key string) bool {
	for i, ch := range key {
		if ch != '_' && !(ch >= 'A' && ch <= 'Z') && !(ch >= 'a' && ch <= 'z') && !(i > 0 && ch >= '0' && ch <= '9') {
			return false
		}
	}
	return key != ""
}

func quotedEnv(input string) (string, string, error) {
	quote := input[0]
	var value strings.Builder
	for i := 1; i < len(input); i++ {
		ch := input[i]
		if ch == quote {
			return value.String(), input[i+1:], nil
		}
		if quote == '"' && ch == '\\' && i+1 < len(input) {
			i++
			switch input[i] {
			case 'n':
				value.WriteByte('\n')
			case 'r':
				value.WriteByte('\r')
			case 't':
				value.WriteByte('\t')
			case '"', '\\', '$':
				value.WriteByte(input[i])
			default:
				value.WriteByte('\\')
				value.WriteByte(input[i])
			}
		} else {
			value.WriteByte(ch)
		}
	}
	return "", "", errors.New("unterminated quoted env value")
}
