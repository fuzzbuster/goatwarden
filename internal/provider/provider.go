package provider

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
)

var (
	// ErrNamespaceNotFound indicates the requested Broker Namespace is not configured.
	ErrNamespaceNotFound = errors.New("namespace not found")
	// ErrSecretNotFound indicates one or more requested secret keys do not exist in the Secret Provider.
	ErrSecretNotFound = errors.New("secret not found")
)

// SecretProvider is the narrow read-only port to an external Secret Provider
// (such as Infisical OSS or Bitwarden). Operations are scoped to logical Broker Namespaces.
type SecretProvider interface {
	// ListSecrets returns available secret key names (metadata only, never values)
	// within the given Namespace.
	ListSecrets(ctx context.Context, namespace string) ([]string, error)

	// FetchSecrets fetches plaintext values for the exact requested key names
	// within the given Namespace.
	FetchSecrets(ctx context.Context, namespace string, keys []string) (map[string]string, error)
}

// ParseSecretRef splits a logical Secret Reference ("<namespace>/<KEY>") on the last slash,
// supporting nested Namespaces such as "prod/billing/STRIPE_API_KEY".
func ParseSecretRef(ref string) (namespace string, key string, err error) {
	if ref == "" {
		return "", "", fmt.Errorf("invalid secret reference: empty")
	}
	if strings.HasPrefix(ref, "/") || strings.HasSuffix(ref, "/") {
		return "", "", fmt.Errorf("invalid secret reference %q: leading or trailing slash", ref)
	}
	idx := strings.LastIndex(ref, "/")
	if idx <= 0 || idx == len(ref)-1 {
		return "", "", fmt.Errorf("invalid secret reference %q: expected <namespace>/<KEY>", ref)
	}
	namespace = ref[:idx]
	key = ref[idx+1:]
	for _, seg := range strings.Split(ref, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", "", fmt.Errorf("invalid secret reference %q: malformed segment", ref)
		}
	}
	return namespace, key, nil
}

// FormatSecretRef joins a Namespace and secret key into a logical Secret Reference.
func FormatSecretRef(namespace, key string) string {
	return namespace + "/" + key
}

// MemoryProvider is a concurrency-safe in-memory SecretProvider useful for
// testing and local development.
type MemoryProvider struct {
	mu      sync.RWMutex
	secrets map[string]map[string]string
	failErr error
}

// NewMemoryProvider constructs a MemoryProvider seeded with namespace -> key -> value data.
func NewMemoryProvider(seed map[string]map[string]string) *MemoryProvider {
	cloned := make(map[string]map[string]string, len(seed))
	for ns, kvs := range seed {
		cloned[ns] = maps.Clone(kvs)
	}
	return &MemoryProvider{secrets: cloned}
}

// SetError forces subsequent ListSecrets and FetchSecrets calls to return err (pass nil to clear).
func (m *MemoryProvider) SetError(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failErr = err
}

func (m *MemoryProvider) ListSecrets(_ context.Context, namespace string) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.failErr != nil {
		return nil, m.failErr
	}
	nsMap, ok := m.secrets[namespace]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrNamespaceNotFound, namespace)
	}
	keys := make([]string, 0, len(nsMap))
	for k := range nsMap {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys, nil
}

func (m *MemoryProvider) FetchSecrets(_ context.Context, namespace string, keys []string) (map[string]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.failErr != nil {
		return nil, m.failErr
	}
	nsMap, ok := m.secrets[namespace]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrNamespaceNotFound, namespace)
	}
	out := make(map[string]string, len(keys))
	for _, k := range keys {
		val, exists := nsMap[k]
		if !exists {
			return nil, fmt.Errorf("%w: %s/%s", ErrSecretNotFound, namespace, k)
		}
		out[k] = val
	}
	return out, nil
}
