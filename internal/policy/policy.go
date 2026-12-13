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

// Evaluator evaluates Access Requests and Secret Reference discovery against configured Policy Rules.
type Evaluator interface {
	EvaluateDetail(input EvalInput) EvalResult
	EvaluateDiscovery(agent AgentContext, secretRef string) Decision
}
