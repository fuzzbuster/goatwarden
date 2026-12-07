package policy

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/goatwarden/goatwarden/internal/risk"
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
	AllowLease   *bool
	MaxLeaseTTL  time.Duration
	MaxRisk      string
}

type compiledRule struct {
	name         string
	agents       []string
	agentTags    []string
	secretRefs   []string
	modes        []string
	commandRegex *regexp.Regexp
	effect       Decision
	allowLease   bool
	maxLeaseTTL  time.Duration
	maxRisk      risk.Level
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
		if !doublestar.ValidatePattern(pat) {
			return compiledRule{}, fmt.Errorf("%s: invalid secret_refs glob pattern %q", label, pat)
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

	if r.MaxLeaseTTL < 0 {
		return compiledRule{}, fmt.Errorf("%s: max_lease_ttl must not be negative", label)
	}
	allowLease := true
	if r.AllowLease != nil {
		allowLease = *r.AllowLease
	}

	var maxRisk risk.Level
	if rawRisk := strings.TrimSpace(r.MaxRisk); rawRisk != "" {
		lvl, err := risk.ParseLevel(rawRisk)
		if err != nil {
			return compiledRule{}, fmt.Errorf("%s: %w", label, err)
		}
		maxRisk = lvl
	}

	return compiledRule{
		name:         strings.TrimSpace(r.Name),
		agents:       agents,
		agentTags:    agentTags,
		secretRefs:   secretRefs,
		modes:        modes,
		commandRegex: cmdRe,
		effect:       effect,
		allowLease:   allowLease,
		maxLeaseTTL:  r.MaxLeaseTTL,
		maxRisk:      maxRisk,
	}, nil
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
	return e.EvaluateDetail(input).Decision
}

// EvaluateDetail returns the aggregated Policy Decision together with most-restrictive
// Lease eligibility constraints across all matched Secret References.
func (e *Engine) EvaluateDetail(input EvalInput) EvalResult {
	if e == nil || len(input.SecretRefs) == 0 {
		return EvalResult{Decision: DecisionDeny, AllowLease: false}
	}

	mode := strings.TrimSpace(input.Mode)
	commandStr := ""
	if mode == ModeCLI && len(input.Command) > 0 {
		commandStr = strings.Join(input.Command, " ")
	}

	reqRisk := risk.LevelLow
	if raw := strings.TrimSpace(input.RiskLevel); raw != "" {
		if parsed, err := risk.ParseLevel(raw); err == nil {
			reqRisk = parsed
		}
	}

	aggregate := DecisionAutoApprove
	allowLease := reqRisk != risk.LevelHigh
	var minMaxLeaseTTL time.Duration

	for _, ref := range input.SecretRefs {
		res := e.evaluateSingle(input.Agent, ref, mode, commandStr, reqRisk)
		if res.Decision == DecisionDeny {
			return EvalResult{Decision: DecisionDeny, AllowLease: false}
		}
		if res.Decision == DecisionRequireApproval {
			aggregate = DecisionRequireApproval
		}
		if !res.AllowLease {
			allowLease = false
		}
		if res.MaxLeaseTTL > 0 && (minMaxLeaseTTL == 0 || res.MaxLeaseTTL < minMaxLeaseTTL) {
			minMaxLeaseTTL = res.MaxLeaseTTL
		}
	}
	return EvalResult{
		Decision:    aggregate,
		AllowLease:  allowLease,
		MaxLeaseTTL: minMaxLeaseTTL,
	}
}

func (e *Engine) evaluateSingle(agent AgentContext, secretRef, mode, commandStr string, reqRisk risk.Level) EvalResult {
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
		eff := r.effect
		allowLease := r.allowLease
		if r.maxRisk != "" && reqRisk.Exceeds(r.maxRisk) {
			switch eff {
			case DecisionAutoApprove:
				// Exceeding max_risk on an auto_approve rule escalates to human approval.
				eff = DecisionRequireApproval
			case DecisionRequireApproval:
				// Exceeding max_risk on a require_approval rule blocks outright.
				eff = DecisionDeny
				allowLease = false
			}
		}
		if reqRisk == risk.LevelHigh {
			allowLease = false
		}
		return EvalResult{
			Decision:    eff,
			AllowLease:  allowLease,
			MaxLeaseTTL: r.maxLeaseTTL,
		}
	}
	return EvalResult{Decision: DecisionDeny, AllowLease: false}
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
		if doublestar.MatchUnvalidated(pat, secretRef) {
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
