package policy

// Decision represents the outcome of evaluating Policy Rules for an Access Request.
type Decision string

const (
	DecisionAutoApprove     Decision = "auto_approve"
	DecisionRequireApproval Decision = "require_approval"
	DecisionDeny            Decision = "deny"
)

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
}

// Evaluator evaluates an Access Request against configured Policy Rules.
type Evaluator interface {
	Evaluate(input EvalInput) Decision
}

// AutoApproveEvaluator approves every Access Request unconditionally.
// Used as the tracer-bullet evaluator before the full YAML Policy Engine is wired.
type AutoApproveEvaluator struct{}

func (AutoApproveEvaluator) Evaluate(_ EvalInput) Decision {
	return DecisionAutoApprove
}

// StaticEvaluator always returns a fixed Decision (useful in tests).
type StaticEvaluator struct {
	Decision Decision
}

func (s StaticEvaluator) Evaluate(_ EvalInput) Decision {
	return s.Decision
}
