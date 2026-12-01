package policy

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/bmatcuk/doublestar"
)

const (
	ModeCLI = "cli"
	ModeAPI = "api"
)

// Rule defines a single declarative Policy Rule evaluated by the Engine.
type Rule struct {
	Name         string
	Agents       []string
	AgentTags    []string
	SecretRefs   []string
	Modes        []string
	CommandRegex string
	Effect       Decision
}

type compiledRule struct {
	name         string
	agents       []string
	agentTags    []string
	secretRefs   []string
	modes        []string
	commandRegex *regexp.Regexp
	effect       Decision
}

// Engine evaluates ordered Policy Rules top-to-bottom on first match per Secret Reference,
// with a strict default-deny fallback and deny-first multi-secret aggregation.
type Engine struct {
	rules []compiledRule
}

// NewDefaultDenyEngine returns a Policy Engine with no rules (denying all requests).
func NewDefaultDenyEngine() *Engine {
	return &Engine{}
}

// NewEngine validates and compiles ordered Policy Rules into a ready-to-evaluate Engine.
func NewEngine(rules []Rule) (*Engine, error) {
	compiled := make([]compiledRule, 0, len(rules))
	for i, raw := range rules {
		cr, err := compileRule(i, raw)
		if err != nil {
			return nil, err
		}
		compiled = append(compiled, cr)
	}
	return &Engine{rules: compiled}, nil
}

func compileRule(idx int, r Rule) (compiledRule, error) {
	label := fmt.Sprintf("policy.rules[%d]", idx)
	if name := strings.TrimSpace(r.Name); name != "" {
		label = fmt.Sprintf("policy.rules[%d] (%s)", idx, name)
	}

	effect := Decision(strings.TrimSpace(string(r.Effect)))
	switch effect {
	case DecisionAutoApprove, DecisionRequireApproval, DecisionDeny:
	default:
		return compiledRule{}, fmt.Errorf("%s: invalid effect %q (must be auto_approve, require_approval, or deny)", label, r.Effect)
	}

	if len(r.SecretRefs) == 0 {
		return compiledRule{}, fmt.Errorf("%s: secret_refs must contain at least one pattern", label)
	}
	secretRefs := make([]string, 0, len(r.SecretRefs))
	for _, rawPattern := range r.SecretRefs {
		pat := strings.TrimSpace(rawPattern)
		if pat == "" {
			return compiledRule{}, fmt.Errorf("%s: secret_refs pattern must not be empty", label)
		}
		if err := validateGlobPattern(pat); err != nil {
			return compiledRule{}, fmt.Errorf("%s: invalid secret_refs glob pattern %q: %w", label, pat, err)
		}
		secretRefs = append(secretRefs, pat)
	}

	modes := make([]string, 0, len(r.Modes))
	for _, rawMode := range r.Modes {
		m := strings.TrimSpace(rawMode)
		if m != ModeCLI && m != ModeAPI {
			return compiledRule{}, fmt.Errorf("%s: invalid mode %q (must be cli or api)", label, rawMode)
		}
		if !slices.Contains(modes, m) {
			modes = append(modes, m)
		}
	}

	var cmdRe *regexp.Regexp
	if rawRegex := strings.TrimSpace(r.CommandRegex); rawRegex != "" {
		if len(modes) > 0 && !slices.Contains(modes, ModeCLI) {
			return compiledRule{}, fmt.Errorf("%s: command_regex cannot be set when modes excludes 'cli'", label)
		}
		re, err := regexp.Compile(rawRegex)
		if err != nil {
			return compiledRule{}, fmt.Errorf("%s: invalid command_regex %q: %w", label, rawRegex, err)
		}
		cmdRe = re
	}

	agents := trimNonEmpty(r.Agents)
	agentTags := trimNonEmpty(r.AgentTags)

	return compiledRule{
		name:         strings.TrimSpace(r.Name),
		agents:       agents,
		agentTags:    agentTags,
		secretRefs:   secretRefs,
		modes:        modes,
		commandRegex: cmdRe,
		effect:       effect,
	}, nil
}

func validateGlobPattern(pattern string) error {
	if _, err := doublestar.Match(pattern, ""); err != nil {
		return err
	}
	for _, seg := range strings.Split(pattern, "/") {
		if _, err := doublestar.Match(seg, "a"); err != nil {
			return err
		}
	}
	return nil
}

func trimNonEmpty(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// Evaluate evaluates every requested Secret Reference top-to-bottom on first match,
// falling back to DecisionDeny, and aggregates outcomes with deny-first precedence:
// deny > require_approval > auto_approve.
func (e *Engine) Evaluate(input EvalInput) Decision {
	if e == nil || len(input.SecretRefs) == 0 {
		return DecisionDeny
	}

	mode := strings.TrimSpace(input.Mode)
	commandStr := ""
	if mode == ModeCLI && len(input.Command) > 0 {
		commandStr = strings.Join(input.Command, " ")
	}

	aggregate := DecisionAutoApprove
	for _, ref := range input.SecretRefs {
		d := e.evaluateSingle(input.Agent, ref, mode, commandStr)
		if d == DecisionDeny {
			return DecisionDeny
		}
		if d == DecisionRequireApproval {
			aggregate = DecisionRequireApproval
		}
	}
	return aggregate
}

func (e *Engine) evaluateSingle(agent AgentContext, secretRef, mode, commandStr string) Decision {
	for i := range e.rules {
		r := &e.rules[i]
		if !r.matchesAgent(agent) {
			continue
		}
		if !r.matchesSecretRef(secretRef) {
			continue
		}
		if !r.matchesModeAndCommand(mode, commandStr) {
			continue
		}
		return r.effect
	}
	return DecisionDeny
}

// EvaluateDiscovery determines the effective policy visible to an Agent for a single
// Secret Reference when no concrete command or execution mode has been submitted yet.
// If the Secret Reference can be requested under at least one allowed execution mode
// (including command_regex-scoped CLI rules) rather than being unconditionally denied,
// it returns DecisionAutoApprove or DecisionRequireApproval; otherwise DecisionDeny.
func (e *Engine) EvaluateDiscovery(agent AgentContext, secretRef string) Decision {
	if e == nil {
		return DecisionDeny
	}

	hasAutoApprove := false
	hasRequireApproval := false

	record := func(d Decision) {
		switch d {
		case DecisionAutoApprove:
			hasAutoApprove = true
		case DecisionRequireApproval:
			hasRequireApproval = true
		}
	}

	// 1. Evaluate API mode exactly (rules with command_regex never apply to API mode).
	for i := range e.rules {
		r := &e.rules[i]
		if !r.matchesAgent(agent) || !r.matchesSecretRef(secretRef) {
			continue
		}
		if r.commandRegex != nil {
			continue
		}
		if len(r.modes) > 0 && !slices.Contains(r.modes, ModeAPI) {
			continue
		}
		record(r.effect)
		break
	}

	// 2. Evaluate CLI mode, accounting for command_regex rules that only match a subset
	// of commands while stopping once an unconditional CLI rule catches all remaining commands.
	for i := range e.rules {
		r := &e.rules[i]
		if !r.matchesAgent(agent) || !r.matchesSecretRef(secretRef) {
			continue
		}
		if len(r.modes) > 0 && !slices.Contains(r.modes, ModeCLI) {
			continue
		}
		if r.commandRegex == nil {
			record(r.effect)
			break
		}
		if r.effect != DecisionDeny {
			record(r.effect)
		}
	}

	if hasRequireApproval {
		return DecisionRequireApproval
	}
	if hasAutoApprove {
		return DecisionAutoApprove
	}
	return DecisionDeny
}

func (r *compiledRule) matchesAgent(agent AgentContext) bool {
	if len(r.agents) == 0 && len(r.agentTags) == 0 {
		return true
	}
	for _, a := range r.agents {
		if a == "*" || a == agent.ID || (agent.Name != "" && a == agent.Name) {
			return true
		}
	}
	for _, ruleTag := range r.agentTags {
		if ruleTag == "*" {
			return true
		}
		if slices.Contains(agent.Tags, ruleTag) {
			return true
		}
	}
	return false
}

func (r *compiledRule) matchesSecretRef(secretRef string) bool {
	for _, pat := range r.secretRefs {
		matched, err := doublestar.Match(pat, secretRef)
		if err == nil && matched {
			return true
		}
	}
	return false
}

func (r *compiledRule) matchesModeAndCommand(mode, commandStr string) bool {
	if len(r.modes) > 0 && !slices.Contains(r.modes, mode) {
		return false
	}
	if r.commandRegex != nil {
		if mode != ModeCLI || commandStr == "" {
			return false
		}
		return r.commandRegex.MatchString(commandStr)
	}
	return true
}
