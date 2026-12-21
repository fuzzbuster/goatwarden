package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/goatwarden/goatwarden/internal/config"
)

func TestLocalProviderConfiguration(t *testing.T) {
	dir := t.TempDir()
	key := strings.Repeat("ab", 32)
	t.Setenv("GOATWARDEN_LOCAL_TEST_KEY", key)
	content := "database:\n  path: " + filepath.Join(dir, "broker.db") + "\nprovider:\n  type: local\n  local:\n    path: " + filepath.Join(dir, "secrets.db") + "\n    key: env:GOATWARDEN_LOCAL_TEST_KEY\n  namespaces:\n    prod: {}\n"
	cfg, err := config.Parse([]byte(content))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Provider.Local.Key != key || len(cfg.Provider.ConfiguredNamespaces()) != 1 {
		t.Fatal("local configuration not resolved")
	}
	for _, replacement := range []string{"invalid-sensitive-key", strings.Repeat("a", 63)} {
		_, err := config.Parse([]byte(strings.Replace(content, "env:GOATWARDEN_LOCAL_TEST_KEY", replacement, 1)))
		if err == nil || strings.Contains(err.Error(), replacement) {
			t.Fatalf("invalid key error must be fixed: %v", err)
		}
	}
	_, err = config.Parse([]byte(strings.Replace(content, "prod: {}", "prod: {workspace_id: outside}", 1)))
	if err == nil {
		t.Fatal("external namespace fields accepted")
	}
	keyFile := filepath.Join(dir, "key")
	if err := os.WriteFile(keyFile, []byte(key+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := config.Parse([]byte(strings.Replace(content, "env:GOATWARDEN_LOCAL_TEST_KEY", "file:"+keyFile, 1))); err != nil {
		t.Fatal(err)
	}
}

func TestLocalDatabaseMustBeIndependent(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "broker.db")
	if err := os.WriteFile(first, nil, 0600); err != nil {
		t.Fatal(err)
	}
	aliases := []string{first, filepath.Join(dir, ".", "broker.db")}
	for _, mode := range []string{"symlink", "hardlink"} {
		alias := filepath.Join(dir, mode)
		var err error
		if mode == "symlink" {
			err = os.Symlink(first, alias)
		} else {
			err = os.Link(first, alias)
		}
		if err != nil {
			t.Fatal(err)
		}
		aliases = append(aliases, alias)
	}
	for _, alias := range aliases {
		if err := config.ValidateLocalPaths(first, alias); err == nil {
			t.Fatalf("alias accepted: %s", alias)
		}
	}
	for _, path := range []string{"", ":memory:", "file:secrets.db", "secrets.db?mode=memory"} {
		if err := config.ValidateLocalPaths(first, path); err == nil {
			t.Fatal("non filesystem local path accepted")
		}
	}
	if err := config.ValidateLocalPaths(first, filepath.Join(dir, "nested", "secrets.db")); err != nil {
		t.Fatal(err)
	}
}
