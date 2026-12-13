package policy_test

import (
	"strings"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/policy"
)

func TestEvaluateDetailAuthorizationContract(t *testing.T) {
	noLease := false
	eng, err := policy.NewEngine([]policy.Rule{
		{SecretRefs: []string{"prod/DENIED"}, Effect: policy.DecisionDeny, MaxLeaseTTL: time.Minute},
		{SecretRefs: []string{"prod/NO_LEASE"}, Effect: policy.DecisionRequireApproval, AllowLease: &noLease, MaxLeaseTTL: 2 * time.Minute},
		{SecretRefs: []string{"dev/FIRST_MATCH"}, Effect: policy.DecisionAutoApprove, MaxLeaseTTL: 10 * time.Minute},
		{SecretRefs: []string{"dev/FIRST_MATCH"}, Effect: policy.DecisionDeny},
		{SecretRefs: []string{"dev/ZERO_CAP"}, Effect: policy.DecisionAutoApprove},
		{SecretRefs: []string{"dev/*"}, Effect: policy.DecisionAutoApprove, MaxLeaseTTL: 10 * time.Minute},
		{SecretRefs: []string{"prod/*"}, Effect: policy.DecisionRequireApproval, MaxLeaseTTL: 5 * time.Minute},
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	for _, tc := range []struct {
		name string
		refs []string
		want policy.EvalResult
	}{
		{"auto approve", []string{"dev/KEY"}, policy.EvalResult{Decision: policy.DecisionAutoApprove, AllowLease: true, MaxLeaseTTL: 10 * time.Minute}},
		{"require approval", []string{"prod/KEY"}, policy.EvalResult{Decision: policy.DecisionRequireApproval, AllowLease: true, MaxLeaseTTL: 5 * time.Minute}},
		{"explicit deny clears lease metadata", []string{"prod/DENIED"}, policy.EvalResult{Decision: policy.DecisionDeny}},
		{"unmatched reference", []string{"other/KEY"}, policy.EvalResult{Decision: policy.DecisionDeny}},
		{"empty references", nil, policy.EvalResult{Decision: policy.DecisionDeny}},
		{"first matching rule wins", []string{"dev/FIRST_MATCH"}, policy.EvalResult{Decision: policy.DecisionAutoApprove, AllowLease: true, MaxLeaseTTL: 10 * time.Minute}},
		{"approval wins over auto approve", []string{"dev/KEY", "prod/KEY"}, policy.EvalResult{Decision: policy.DecisionRequireApproval, AllowLease: true, MaxLeaseTTL: 5 * time.Minute}},
		{"deny wins over approval", []string{"prod/KEY", "prod/DENIED"}, policy.EvalResult{Decision: policy.DecisionDeny}},
		{"unmatched reference denies mixed request", []string{"dev/KEY", "other/KEY"}, policy.EvalResult{Decision: policy.DecisionDeny}},
		{"rule forbids lease", []string{"prod/NO_LEASE"}, policy.EvalResult{Decision: policy.DecisionRequireApproval, MaxLeaseTTL: 2 * time.Minute}},
		{"one rule forbids mixed lease", []string{"dev/KEY", "prod/NO_LEASE"}, policy.EvalResult{Decision: policy.DecisionRequireApproval, MaxLeaseTTL: 2 * time.Minute}},
		{"zero TTL means no policy cap", []string{"dev/ZERO_CAP"}, policy.EvalResult{Decision: policy.DecisionAutoApprove, AllowLease: true}},
		{"positive TTL caps uncapped reference", []string{"dev/ZERO_CAP", "dev/KEY"}, policy.EvalResult{Decision: policy.DecisionAutoApprove, AllowLease: true, MaxLeaseTTL: 10 * time.Minute}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := policy.EvalInput{SecretRefs: tc.refs, Mode: policy.ModeCLI, Command: []string{"psql"}, RiskLevel: "low"}
			if got := eng.EvaluateDetail(input); got != tc.want {
				t.Fatalf("EvaluateDetail = %+v, want %+v", got, tc.want)
			}
			if len(tc.refs) == 2 {
				input.SecretRefs = []string{tc.refs[1], tc.refs[0]}
				if got := eng.EvaluateDetail(input); got != tc.want {
					t.Fatalf("EvaluateDetail with reversed references = %+v, want %+v", got, tc.want)
				}
			}
		})
	}
}

func TestEvaluateDetailDefaultDeny(t *testing.T) {
	for _, eng := range []*policy.Engine{nil, policy.NewDefaultDenyEngine()} {
		got := eng.EvaluateDetail(policy.EvalInput{SecretRefs: []string{"prod/KEY"}})
		if want := (policy.EvalResult{Decision: policy.DecisionDeny}); got != want {
			t.Fatalf("EvaluateDetail = %+v, want %+v", got, want)
		}
	}
}

func TestEvaluateDetailRiskEscalation(t *testing.T) {
	noLease := false
	for _, tc := range []struct {
		name       string
		effect     policy.Decision
		maxRisk    string
		risk       string
		allowLease *bool
		want       policy.EvalResult
	}{
		{"default risk is low", policy.DecisionAutoApprove, "low", "", nil, policy.EvalResult{Decision: policy.DecisionAutoApprove, AllowLease: true, MaxLeaseTTL: 5 * time.Minute}},
		{"equal risk stays auto approved", policy.DecisionAutoApprove, "medium", "medium", nil, policy.EvalResult{Decision: policy.DecisionAutoApprove, AllowLease: true, MaxLeaseTTL: 5 * time.Minute}},
		{"medium risk escalates auto approval", policy.DecisionAutoApprove, "low", "medium", nil, policy.EvalResult{Decision: policy.DecisionRequireApproval, AllowLease: true, MaxLeaseTTL: 5 * time.Minute}},
		{"high risk escalates auto approval and blocks lease", policy.DecisionAutoApprove, "low", "high", nil, policy.EvalResult{Decision: policy.DecisionRequireApproval, MaxLeaseTTL: 5 * time.Minute}},
		{"risk escalation retains rule lease prohibition", policy.DecisionAutoApprove, "low", "medium", &noLease, policy.EvalResult{Decision: policy.DecisionRequireApproval, MaxLeaseTTL: 5 * time.Minute}},
		{"equal risk stays pending", policy.DecisionRequireApproval, "medium", "medium", nil, policy.EvalResult{Decision: policy.DecisionRequireApproval, AllowLease: true, MaxLeaseTTL: 5 * time.Minute}},
		{"medium risk escalates approval to deny", policy.DecisionRequireApproval, "low", "medium", nil, policy.EvalResult{Decision: policy.DecisionDeny}},
		{"high risk escalates approval to deny", policy.DecisionRequireApproval, "medium", "high", nil, policy.EvalResult{Decision: policy.DecisionDeny}},
		{"unbounded high risk auto approval blocks lease", policy.DecisionAutoApprove, "", "high", nil, policy.EvalResult{Decision: policy.DecisionAutoApprove, MaxLeaseTTL: 5 * time.Minute}},
		{"unbounded high risk approval blocks lease", policy.DecisionRequireApproval, "", " HIGH ", nil, policy.EvalResult{Decision: policy.DecisionRequireApproval, MaxLeaseTTL: 5 * time.Minute}},
		{"deny remains deny", policy.DecisionDeny, "low", "high", nil, policy.EvalResult{Decision: policy.DecisionDeny}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eng, err := policy.NewEngine([]policy.Rule{{
				SecretRefs: []string{"prod/*"}, Effect: tc.effect, MaxRisk: tc.maxRisk,
				AllowLease: tc.allowLease, MaxLeaseTTL: 5 * time.Minute,
			}})
			if err != nil {
				t.Fatalf("NewEngine: %v", err)
			}
			got := eng.EvaluateDetail(policy.EvalInput{SecretRefs: []string{"prod/KEY"}, Mode: policy.ModeCLI, Command: []string{"psql"}, RiskLevel: tc.risk})
			if got != tc.want {
				t.Fatalf("EvaluateDetail = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestEvaluateDetailMixedRiskEscalation(t *testing.T) {
	for _, tc := range []struct {
		name   string
		effect policy.Decision
		risk   string
		want   policy.EvalResult
	}{
		{"approval escalation controls mixed decision", policy.DecisionAutoApprove, "medium", policy.EvalResult{Decision: policy.DecisionRequireApproval, AllowLease: true, MaxLeaseTTL: 3 * time.Minute}},
		{"denial escalation denies entire request", policy.DecisionRequireApproval, "medium", policy.EvalResult{Decision: policy.DecisionDeny}},
		{"high risk blocks entire lease", policy.DecisionAutoApprove, "high", policy.EvalResult{Decision: policy.DecisionRequireApproval, MaxLeaseTTL: 3 * time.Minute}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eng, err := policy.NewEngine([]policy.Rule{
				{SecretRefs: []string{"prod/*"}, Effect: tc.effect, MaxRisk: "low", MaxLeaseTTL: 5 * time.Minute},
				{SecretRefs: []string{"**"}, Effect: policy.DecisionAutoApprove, MaxLeaseTTL: 3 * time.Minute},
			})
			if err != nil {
				t.Fatalf("NewEngine: %v", err)
			}
			for _, refs := range [][]string{{"dev/KEY", "prod/KEY"}, {"prod/KEY", "dev/KEY"}} {
				got := eng.EvaluateDetail(policy.EvalInput{SecretRefs: refs, Mode: policy.ModeCLI, Command: []string{"psql"}, RiskLevel: tc.risk})
				if got != tc.want {
					t.Fatalf("EvaluateDetail(%v) = %+v, want %+v", refs, got, tc.want)
				}
			}
		})
	}
}

func TestEvaluateDetailMatchesAgentModeAndCommand(t *testing.T) {
	eng, err := policy.NewEngine([]policy.Rule{{
		Agents: []string{"agent-id", "agent-name"}, AgentTags: []string{"ops"},
		SecretRefs: []string{"prod/**"}, Modes: []string{policy.ModeCLI},
		CommandRegex: `^psql(?: |$)`, Effect: policy.DecisionAutoApprove,
	}})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	for _, tc := range []struct {
		name    string
		agent   policy.AgentContext
		mode    string
		command []string
		want    policy.EvalResult
	}{
		{"agent ID", policy.AgentContext{ID: "agent-id"}, policy.ModeCLI, []string{"psql", "-c", "SELECT 1"}, policy.EvalResult{Decision: policy.DecisionAutoApprove, AllowLease: true}},
		{"agent name", policy.AgentContext{Name: "agent-name"}, policy.ModeCLI, []string{"psql"}, policy.EvalResult{Decision: policy.DecisionAutoApprove, AllowLease: true}},
		{"agent tag", policy.AgentContext{Tags: []string{"dev", "ops"}}, policy.ModeCLI, []string{"psql"}, policy.EvalResult{Decision: policy.DecisionAutoApprove, AllowLease: true}},
		{"other agent", policy.AgentContext{ID: "other"}, policy.ModeCLI, []string{"psql"}, policy.EvalResult{Decision: policy.DecisionDeny}},
		{"API mode", policy.AgentContext{ID: "agent-id"}, policy.ModeAPI, []string{"psql"}, policy.EvalResult{Decision: policy.DecisionDeny}},
		{"other command", policy.AgentContext{ID: "agent-id"}, policy.ModeCLI, []string{"curl"}, policy.EvalResult{Decision: policy.DecisionDeny}},
		{"empty command", policy.AgentContext{ID: "agent-id"}, policy.ModeCLI, nil, policy.EvalResult{Decision: policy.DecisionDeny}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := eng.EvaluateDetail(policy.EvalInput{Agent: tc.agent, SecretRefs: []string{"prod/billing/KEY"}, Mode: tc.mode, Command: tc.command})
			if got != tc.want {
				t.Fatalf("EvaluateDetail = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestEvaluateDiscoveryKeepsCommandIndependentSemantics(t *testing.T) {
	for _, tc := range []struct {
		name  string
		rules []policy.Rule
		want  policy.Decision
	}{
		{"CLI command can be requested", []policy.Rule{
			{SecretRefs: []string{"prod/*"}, Modes: []string{policy.ModeCLI}, CommandRegex: `^psql$`, Effect: policy.DecisionAutoApprove, MaxRisk: "low"},
		}, policy.DecisionAutoApprove},
		{"API mode can be requested despite CLI denial", []policy.Rule{
			{SecretRefs: []string{"prod/*"}, Modes: []string{policy.ModeCLI}, Effect: policy.DecisionDeny},
			{SecretRefs: []string{"prod/*"}, Modes: []string{policy.ModeAPI}, Effect: policy.DecisionRequireApproval},
		}, policy.DecisionRequireApproval},
		{"unconditional denial blocks later CLI rules", []policy.Rule{
			{SecretRefs: []string{"prod/*"}, Effect: policy.DecisionDeny},
			{SecretRefs: []string{"prod/*"}, Modes: []string{policy.ModeCLI}, CommandRegex: `^psql$`, Effect: policy.DecisionAutoApprove},
		}, policy.DecisionDeny},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eng, err := policy.NewEngine(tc.rules)
			if err != nil {
				t.Fatalf("NewEngine: %v", err)
			}
			if got := eng.EvaluateDiscovery(policy.AgentContext{}, "prod/KEY"); got != tc.want {
				t.Fatalf("EvaluateDiscovery = %q, want %q", got, tc.want)
			}
			if got := eng.EvaluateDetail(policy.EvalInput{SecretRefs: []string{"prod/KEY"}, Mode: policy.ModeCLI}); got != (policy.EvalResult{Decision: policy.DecisionDeny}) {
				t.Fatalf("CLI request without a command = %+v, want deny", got)
			}
		})
	}
}

func TestInvalidRuleIncludesConfiguredName(t *testing.T) {
	_, err := policy.NewEngine([]policy.Rule{
		{SecretRefs: []string{"dev/*"}, Effect: policy.DecisionAutoApprove},
		{Name: "  production-approval  ", SecretRefs: []string{"prod/*"}, Effect: policy.DecisionRequireApproval, MaxLeaseTTL: -time.Second},
	})
	if err == nil || !strings.Contains(err.Error(), "policy.rules[1] (production-approval): max_lease_ttl must not be negative") {
		t.Fatalf("expected configuration error with rule index and name, got %v", err)
	}
}
