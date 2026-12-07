package policy

import "time"

// Decision represents the outcome of evaluating Policy Rules for an Access Request.
type Decision string

const (
	DecisionAutoApprove     Decision = "auto_approve"
	DecisionRequireApproval Decision = "require_approval"
	DecisionDeny            Decision = "deny"
)

// EvalResult captures both the Policy Decision and Lease eligibility constraints
// aggregated across all requested Secret References.
type EvalResult struct {
	Decision    Decision
	AllowLease  bool
	MaxLeaseTTL time.Duration
}

// AgentContext carries the authenticated Agent attributes available to Policy Rules.
type AgentContext struct {
	ID   string
	Name string
	Tags []string
}

// EvalInput is the complete input evaluated against Policy Rules for an Access Request.
type EvalInput struct {
	Agent      AgentContext
	SecretRefs []string
	Mode       string
	Command    []string
	Action     string
	RiskLevel  string
}

// Evaluator evaluates an Access Request against configured Policy Rules.
type Evaluator interface {
	Evaluate(input EvalInput) Decision
	EvaluateDiscovery(agent AgentContext, secretRef string) Decision
}

// DetailEvaluator is optionally implemented by Evaluators that expose Lease
// eligibility metadata alongside the core Decision.
type DetailEvaluator interface {
	EvaluateDetail(input EvalInput) EvalResult
}

// AutoApproveEvaluator approves every Access Request unconditionally.
// Used in tests that do not focus on Policy Rule enforcement.
type AutoApproveEvaluator struct{}

func (AutoApproveEvaluator) Evaluate(_ EvalInput) Decision {
	return DecisionAutoApprove
}

func (AutoApproveEvaluator) EvaluateDetail(_ EvalInput) EvalResult {
	return EvalResult{Decision: DecisionAutoApprove, AllowLease: true}
}

func (AutoApproveEvaluator) EvaluateDiscovery(_ AgentContext, _ string) Decision {
	return DecisionAutoApprove
}
