package cli

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode"

	"github.com/goatwarden/goatwarden/internal/provider"
)

const gwTemplatePrefix = "gw://"

var errNoSecretRefs = errors.New("at least one Secret Reference is required via -s or --env-file")

type envMapping struct {
	envName   string
	secretRef string
}

type envPlan struct {
	secretMappings []envMapping
	literalEnvs    map[string]string
	secretRefs     []string
}

// buildEnvPlan resolves all three environment mapping layers in precedence order:
//  1. --env-file entries (gw://<namespace>/<KEY> secret templates and plain literals)
//  2. -s <namespace>/<KEY> (same-name default) and -s <ENV>=<namespace>/<KEY> (explicit rename)
//
// Later entries override earlier entries for the same target environment variable name.
func buildEnvPlan(envFiles []string, secretSpecs []string) (*envPlan, error) {
	type entry struct {
		isSecret  bool
		secretRef string
		literal   string
	}
	byEnv := make(map[string]entry)
	order := make([]string, 0)
	record := func(envName string, e entry) {
		if _, exists := byEnv[envName]; !exists {
			order = append(order, envName)
		}
		byEnv[envName] = e
	}

	for _, path := range envFiles {
		if err := parseEnvFile(path, func(envName string, isSecret bool, val string) {
			if isSecret {
				record(envName, entry{isSecret: true, secretRef: val})
			} else {
				record(envName, entry{isSecret: false, literal: val})
			}
		}); err != nil {
			return nil, err
		}
	}

	for _, spec := range secretSpecs {
		envName, ref, err := parseSecretFlagSpec(spec)
		if err != nil {
			return nil, err
		}
		record(envName, entry{isSecret: true, secretRef: ref})
	}

	plan := &envPlan{
		secretMappings: make([]envMapping, 0),
		literalEnvs:    make(map[string]string),
		secretRefs:     make([]string, 0),
	}
	seenRefs := make(map[string]struct{})
	for _, envName := range order {
		e := byEnv[envName]
		if e.isSecret {
			plan.secretMappings = append(plan.secretMappings, envMapping{
				envName:   envName,
				secretRef: e.secretRef,
			})
			if _, ok := seenRefs[e.secretRef]; !ok {
				seenRefs[e.secretRef] = struct{}{}
				plan.secretRefs = append(plan.secretRefs, e.secretRef)
			}
		} else {
			plan.literalEnvs[envName] = e.literal
		}
	}

	if len(plan.secretRefs) == 0 {
		return nil, errNoSecretRefs
	}
	return plan, nil
}

func parseSecretFlagSpec(raw string) (envName string, secretRef string, err error) {
	spec := strings.TrimSpace(raw)
	if spec == "" {
		return "", "", fmt.Errorf("secret specification must not be empty")
	}

	if left, right, hasEq := strings.Cut(spec, "="); hasEq {
		envName = strings.TrimSpace(left)
		secretRef = strings.TrimSpace(right)
		if err := validateEnvVarName(envName); err != nil {
			return "", "", fmt.Errorf("invalid secret mapping %q: %w", raw, err)
		}
		if _, _, err := provider.ParseSecretRef(secretRef); err != nil {
			return "", "", fmt.Errorf("invalid secret mapping %q: %w", raw, err)
		}
		return envName, secretRef, nil
	}

	_, key, err := provider.ParseSecretRef(spec)
	if err != nil {
		return "", "", err
	}
	if err := validateEnvVarName(key); err != nil {
		return "", "", fmt.Errorf("secret key %q from %q is not a valid environment variable name: %w", key, raw, err)
	}
	return key, spec, nil
}

func parseEnvFile(path string, emit func(envName string, isSecret bool, val string)) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open env file %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	scanner := bufio.NewScanner(f)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSuffix(scanner.Text(), "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "export ") || strings.HasPrefix(trimmed, "export\t") {
			trimmed = strings.TrimSpace(trimmed[len("export"):])
		}

		left, right, ok := strings.Cut(trimmed, "=")
		if !ok {
			return fmt.Errorf("env file %q line %d: expected KEY=VALUE", path, lineNo)
		}
		envName := strings.TrimSpace(left)
		if err := validateEnvVarName(envName); err != nil {
			return fmt.Errorf("env file %q line %d: %w", path, lineNo, err)
		}

		val := unquoteEnvValue(strings.TrimSpace(right))
		if strings.HasPrefix(val, gwTemplatePrefix) {
			ref := strings.TrimSpace(strings.TrimPrefix(val, gwTemplatePrefix))
			if _, _, err := provider.ParseSecretRef(ref); err != nil {
				return fmt.Errorf("env file %q line %d: %w", path, lineNo, err)
			}
			emit(envName, true, ref)
			continue
		}
		emit(envName, false, val)
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read env file %q: %w", path, err)
	}
	return nil
}

func unquoteEnvValue(raw string) string {
	if len(raw) >= 2 {
		if (raw[0] == '"' && raw[len(raw)-1] == '"') || (raw[0] == '\'' && raw[len(raw)-1] == '\'') {
			return raw[1 : len(raw)-1]
		}
	}
	return raw
}

func validateEnvVarName(name string) error {
	if name == "" {
		return fmt.Errorf("environment variable name must not be empty")
	}
	if isBrokerCredentialEnv(name) {
		return fmt.Errorf("environment variable name %q is reserved for Broker authentication", name)
	}
	for _, r := range name {
		if r == '=' || r == 0 || unicode.IsSpace(r) {
			return fmt.Errorf("invalid environment variable name %q", name)
		}
	}
	return nil
}

func isBrokerCredentialEnv(name string) bool {
	return strings.EqualFold(name, envAgentToken) || strings.EqualFold(name, envApproverToken)
}

// buildChildEnviron merges the inherited process environment (excluding Broker credentials),
// plain literal overrides from --env-file, and redeemed secrets strictly in memory.
func buildChildEnviron(baseEnviron []string, plan *envPlan, redeemed map[string]string) ([]string, error) {
	overrides := make(map[string]string, len(plan.literalEnvs)+len(plan.secretMappings))
	for k, v := range plan.literalEnvs {
		overrides[k] = v
	}
	for _, m := range plan.secretMappings {
		val, ok := redeemed[m.secretRef]
		if !ok {
			return nil, fmt.Errorf("broker did not return value for Secret Reference %q", m.secretRef)
		}
		overrides[m.envName] = val
	}

	result := make([]string, 0, len(baseEnviron)+len(overrides))
	seen := make(map[string]struct{}, len(baseEnviron)+len(overrides))
	for _, kv := range baseEnviron {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if isBrokerCredentialEnv(k) {
			continue
		}
		if overrideVal, overridden := overrides[k]; overridden {
			if _, added := seen[k]; !added {
				result = append(result, k+"="+overrideVal)
				seen[k] = struct{}{}
			}
			continue
		}
		if _, added := seen[k]; !added {
			result = append(result, kv)
			seen[k] = struct{}{}
		}
	}

	for k, v := range plan.literalEnvs {
		if _, added := seen[k]; !added {
			result = append(result, k+"="+v)
			seen[k] = struct{}{}
		}
	}
	for _, m := range plan.secretMappings {
		if _, added := seen[m.envName]; !added {
			result = append(result, m.envName+"="+overrides[m.envName])
			seen[m.envName] = struct{}{}
		}
	}

	return result, nil
}
