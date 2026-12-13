package provider

import (
	"errors"
	"strings"
)

var ErrUnsupportedBitwardenItemField = errors.New("unsupported bitwarden item field")

func ValidateBitwardenItemField(raw string) error {
	spec := strings.TrimSpace(raw)
	lower := strings.ToLower(spec)
	switch lower {
	case "", "auto", "password", "username", "notes", "uri", "totp":
		return nil
	}
	if strings.HasPrefix(lower, "field:") {
		if strings.TrimSpace(spec[len("field:"):]) == "" {
			return errors.New("field: prefix requires a custom field name")
		}
		return nil
	}
	return ErrUnsupportedBitwardenItemField
}
