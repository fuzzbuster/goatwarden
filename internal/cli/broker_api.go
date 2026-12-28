package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/spf13/cobra"

	"github.com/goatwarden/goatwarden/internal/provider/local"
)

const (
	envBrokerURL     = "GOATWARDEN_URL"
	envAgentToken    = "GOATWARDEN_TOKEN"
	envApproverToken = "GOATWARDEN_APPROVER_TOKEN"

	defaultHTTPTimeout = 35 * time.Second
	defaultPollWait    = 20 * time.Second
)

var (
	errPolicyDenied       = errors.New("access request denied by policy")
	errReapprovalRequired = errors.New("access request requires human reapproval")
	errRateLimited        = errors.New("rate limit exceeded")
	errTooManyPending     = errors.New("too many pending access requests")
	errSSEFallback        = errors.New("sse unavailable; fall back to long-polling")
)

type agentConnFlags struct {
	brokerURL string
	agentKey  string
}

func bindAgentConnFlags(cmd *cobra.Command, cfg *agentConnFlags) {
	cmd.Flags().StringVar(&cfg.brokerURL, "url", "", "Broker base URL (env: GOATWARDEN_URL)")
	cmd.Flags().StringVar(&cfg.agentKey, "token", "", "Agent API key (env: GOATWARDEN_TOKEN)")
}

func (c *agentConnFlags) resolve() (brokerURL string, agentKey string, err error) {
	brokerURL = strings.TrimSpace(c.brokerURL)
	if brokerURL == "" {
		brokerURL = strings.TrimSpace(os.Getenv(envBrokerURL))
	}
	agentKey = strings.TrimSpace(c.agentKey)
	if agentKey == "" {
		agentKey = strings.TrimSpace(os.Getenv(envAgentToken))
	}
	if brokerURL == "" {
		return "", "", fmt.Errorf("broker URL is required (set --url or %s)", envBrokerURL)
	}
	if agentKey == "" {
		return "", "", fmt.Errorf("agent API key is required (set --token or %s)", envAgentToken)
	}
	return strings.TrimRight(brokerURL, "/"), agentKey, nil
}

type brokerAPIError struct {
	Error     string `json:"error"`
	Message   string `json:"message"`
	RequestID string `json:"request_id,omitempty"`
}

func (e *brokerAPIError) format(statusCode int) string {
	if e != nil && e.Message != "" {
		if e.Error != "" {
			return fmt.Sprintf("broker error (%d %s): %s", statusCode, e.Error, e.Message)
		}
		return fmt.Sprintf("broker error (%d): %s", statusCode, e.Message)
	}
	return fmt.Sprintf("broker returned HTTP %d", statusCode)
}

type discoveredSecret struct {
	SecretRef string `json:"secret_ref"`
	Namespace string `json:"namespace"`
	Key       string `json:"key"`
	Policy    string `json:"policy"`
}

type listSecretsPayload struct {
	Secrets []discoveredSecret `json:"secrets"`
}

type createAccessRequestPayload struct {
	SecretRefs []string `json:"secret_refs"`
	Mode       string   `json:"mode"`
	Command    []string `json:"command"`
	Reason     string   `json:"reason,omitempty"`
	TTLSeconds int      `json:"ttl_seconds,omitempty"`
}

type grantSummaryResponse struct {
	ID                  string     `json:"id"`
	Mode                string     `json:"mode"`
	ScopeSecretRefs     []string   `json:"scope_secret_refs"`
	ScopeCommandPattern *string    `json:"scope_command_pattern,omitempty"`
	MaxUses             int        `json:"max_uses"`
	RemainingUses       int        `json:"remaining_uses"`
	ExpiresAt           time.Time  `json:"expires_at"`
	ConsumedAt          *time.Time `json:"consumed_at,omitempty"`
	RevokedAt           *time.Time `json:"revoked_at,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
}

type accessRequestResponse struct {
	ID                 string                `json:"id"`
	AgentID            string                `json:"agent_id,omitempty"`
	AgentName          string                `json:"agent_name,omitempty"`
	AgentTags          []string              `json:"agent_tags,omitempty"`
	Status             string                `json:"status"`
	ApprovalSource     string                `json:"approval_source,omitempty"`
	SecretRefs         []string              `json:"secret_refs"`
	Mode               string                `json:"mode"`
	Command            []string              `json:"command,omitempty"`
	Action             *string               `json:"action,omitempty"`
	Reason             *string               `json:"reason,omitempty"`
	ApproverID         *string               `json:"approver_id,omitempty"`
	DecisionNote       *string               `json:"decision_note,omitempty"`
	ClientIP           string                `json:"client_ip,omitempty"`
	RiskLevel          string                `json:"risk_level,omitempty"`
	RiskReasons        []string              `json:"risk_reasons,omitempty"`
	AllowLease         bool                  `json:"allow_lease,omitempty"`
	MaxLeaseTTLSeconds int                   `json:"max_lease_ttl_seconds,omitempty"`
	ExpiresAt          time.Time             `json:"expires_at"`
	DecidedAt          *time.Time            `json:"decided_at,omitempty"`
	CreatedAt          time.Time             `json:"created_at,omitempty"`
	Grant              *grantSummaryResponse `json:"grant,omitempty"`
}

type listApprovalsPayload struct {
	Approvals []accessRequestResponse `json:"approvals"`
}

type decisionPayload struct {
	Note                string `json:"note,omitempty"`
	GrantMode           string `json:"grant_mode,omitempty"`
	LeaseTTL            string `json:"lease_ttl,omitempty"`
	MaxUses             int    `json:"max_uses,omitempty"`
	ScopeCommandPattern string `json:"scope_command_pattern,omitempty"`
}

type leaseResponse struct {
	ID                  string     `json:"id"`
	RequestID           string     `json:"request_id"`
	AgentID             string     `json:"agent_id"`
	AgentName           string     `json:"agent_name,omitempty"`
	Mode                string     `json:"mode"`
	ScopeSecretRefs     []string   `json:"scope_secret_refs"`
	ScopeCommandPattern *string    `json:"scope_command_pattern,omitempty"`
	MaxUses             int        `json:"max_uses"`
	RemainingUses       int        `json:"remaining_uses"`
	Active              bool       `json:"active"`
	ExpiresAt           time.Time  `json:"expires_at"`
	ConsumedAt          *time.Time `json:"consumed_at,omitempty"`
	RevokedAt           *time.Time `json:"revoked_at,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
}

type listLeasesPayload struct {
	Leases []leaseResponse `json:"leases"`
}

type redeemResponsePayload struct {
	Secrets map[string]string `json:"secrets"`
}

type completeRequestPayload struct {
	ExitCode   int   `json:"exit_code"`
	DurationMS int64 `json:"duration_ms"`
}

type createAgentPayload struct {
	Name string   `json:"name"`
	Tags []string `json:"tags"`
}

type adminAgentResponse struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Tags      []string   `json:"tags"`
	KeyPrefix string     `json:"key_prefix"`
	APIKey    string     `json:"api_key,omitempty"`
	RevokedAt *time.Time `json:"revoked_at"`
	CreatedAt time.Time  `json:"created_at"`
}

type listAgentsPayload struct {
	Agents []adminAgentResponse `json:"agents"`
}

type brokerAPI struct {
	baseURL      string
	token        string
	http         *resty.Client
	streamClient *http.Client
}

func newBrokerAPI(brokerURL, token string) *brokerAPI {
	trimmed := strings.TrimRight(brokerURL, "/")
	r := resty.New().
		SetBaseURL(trimmed).
		SetHeader("Authorization", "Bearer "+token).
		SetHeader("Accept", "application/json").
		SetTimeout(defaultHTTPTimeout)
	return &brokerAPI{
		baseURL:      trimmed,
		token:        token,
		http:         r,
		streamClient: &http.Client{Timeout: 0},
	}
}

func (a *brokerAPI) ListSecrets(ctx context.Context) ([]discoveredSecret, error) {
	var okResp listSecretsPayload
	var errResp brokerAPIError

	resp, err := a.http.R().
		SetContext(ctx).
		SetResult(&okResp).
		SetError(&errResp).
		Get("/v1/secrets")
	if err != nil {
		return nil, fmt.Errorf("list secrets from broker: %w", err)
	}
	if resp.StatusCode() != http.StatusOK {
		return nil, errors.New(errResp.format(resp.StatusCode()))
	}
	if okResp.Secrets == nil {
		return []discoveredSecret{}, nil
	}
	return okResp.Secrets, nil
}

func (a *brokerAPI) CreateAccessRequest(ctx context.Context, payload createAccessRequestPayload) (*accessRequestResponse, error) {
	var okResp accessRequestResponse
	var errResp brokerAPIError

	resp, err := a.http.R().
		SetContext(ctx).
		SetBody(payload).
		SetResult(&okResp).
		SetError(&errResp).
		Post("/v1/requests")
	if err != nil {
		return nil, fmt.Errorf("submit access request to broker: %w", err)
	}
	if resp.StatusCode() == http.StatusForbidden && errResp.Error == "policy_denied" {
		denied := &accessRequestResponse{ID: errResp.RequestID, Status: "denied"}
		msg := strings.TrimSpace(errResp.Message)
		if msg != "" && !strings.EqualFold(msg, errPolicyDenied.Error()) {
			return denied, fmt.Errorf("%w: %s", errPolicyDenied, msg)
		}
		return denied, errPolicyDenied
	}
	if resp.StatusCode() == http.StatusTooManyRequests {
		base := errRateLimited
		if errResp.Error == "too_many_pending" {
			base = errTooManyPending
		}
		msg := strings.TrimSpace(errResp.Message)
		retryAfter := strings.TrimSpace(resp.Header().Get("Retry-After"))
		if retryAfter != "" {
			if msg != "" {
				return nil, fmt.Errorf("%w: %s (retry after %ss)", base, msg, retryAfter)
			}
			return nil, fmt.Errorf("%w (retry after %ss)", base, retryAfter)
		}
		if msg != "" {
			return nil, fmt.Errorf("%w: %s", base, msg)
		}
		return nil, base
	}
	if resp.StatusCode() != http.StatusCreated {
		return nil, errors.New(errResp.format(resp.StatusCode()))
	}
	return &okResp, nil
}

func (a *brokerAPI) GetAccessRequest(ctx context.Context, requestID string, wait time.Duration) (*accessRequestResponse, error) {
	var okResp accessRequestResponse
	var errResp brokerAPIError

	req := a.http.R().
		SetContext(ctx).
		SetPathParam("id", requestID).
		SetResult(&okResp).
		SetError(&errResp)
	if wait > 0 {
		req.SetQueryParam("wait", formatPollWait(wait))
	}

	resp, err := req.Get("/v1/requests/{id}")
	if err != nil {
		return nil, fmt.Errorf("poll access request %s: %w", requestID, err)
	}
	if resp.StatusCode() != http.StatusOK {
		return nil, errors.New(errResp.format(resp.StatusCode()))
	}
	return &okResp, nil
}

// StreamAccessRequest consumes GET /v1/requests/{id}/events (SSE) until a non-pending
// status frame arrives or ctx ends. If SSE is unsupported or the stream ends prematurely
// while pending, it returns an error wrapping errSSEFallback so the caller can degrade
// seamlessly to ?wait=20s long-polling.
func (a *brokerAPI) StreamAccessRequest(ctx context.Context, requestID string) (*accessRequestResponse, error) {
	endpoint := a.baseURL + "/v1/requests/" + url.PathEscape(requestID) + "/events"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build sse request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")

	resp, err := a.streamClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("%w: %v", errSSEFallback, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotImplemented {
		return nil, fmt.Errorf("%w: HTTP %d", errSSEFallback, resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK {
		var errResp brokerAPIError
		_ = json.NewDecoder(resp.Body).Decode(&errResp)
		return nil, errors.New(errResp.format(resp.StatusCode))
	}
	if !strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream") {
		return nil, fmt.Errorf("%w: unexpected content-type %q", errSSEFallback, resp.Header.Get("Content-Type"))
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	var (
		eventName string
		dataLines []string
	)
	dispatch := func() (*accessRequestResponse, bool) {
		if len(dataLines) == 0 {
			eventName = ""
			return nil, false
		}
		raw := strings.Join(dataLines, "\n")
		ev := eventName
		eventName = ""
		dataLines = dataLines[:0]

		if ev != "" && ev != "status" {
			return nil, false
		}
		var ar accessRequestResponse
		if err := json.Unmarshal([]byte(raw), &ar); err != nil {
			return nil, false
		}
		if ar.Status != "" && ar.Status != "pending" {
			return &ar, true
		}
		return nil, false
	}

	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" {
			if ar, done := dispatch(); done {
				return ar, nil
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "event:"):
			eventName = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case strings.HasPrefix(line, "data:"):
			dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	if ar, done := dispatch(); done {
		return ar, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("%w: %v", errSSEFallback, err)
	}
	return nil, fmt.Errorf("%w: stream closed before terminal decision", errSSEFallback)
}

func (a *brokerAPI) RedeemAccessRequest(ctx context.Context, requestID string) (map[string]string, error) {
	var okResp redeemResponsePayload
	var errResp brokerAPIError

	resp, err := a.http.R().
		SetContext(ctx).
		SetPathParam("id", requestID).
		SetResult(&okResp).
		SetError(&errResp).
		Post("/v1/requests/{id}/redeem")
	if err != nil {
		return nil, fmt.Errorf("redeem grant for access request %s: %w", requestID, err)
	}
	if resp.StatusCode() == http.StatusConflict && errResp.Error == "reapproval_required" {
		return nil, errReapprovalRequired
	}
	if resp.StatusCode() == http.StatusForbidden && errResp.Error == "policy_denied" {
		return nil, errPolicyDenied
	}
	if resp.StatusCode() != http.StatusOK {
		return nil, errors.New(errResp.format(resp.StatusCode()))
	}
	if okResp.Secrets == nil {
		return map[string]string{}, nil
	}
	return okResp.Secrets, nil
}

// CompleteAccessRequest reports the already-computed command outcome. Only
// sending the report is retried here; the underlying command never runs again.
// A server that already recorded the result (already_completed, including a
// retry that arrived after the first attempt succeeded) is treated as success.
func (a *brokerAPI) CompleteAccessRequest(ctx context.Context, requestID string, exitCode int, durationMS int64) error {
	const maxAttempts = 3
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			backoff := 200 * time.Millisecond << (attempt - 1)
			select {
			case <-ctx.Done():
				return lastErr
			case <-time.After(backoff):
			}
		}
		var errResp brokerAPIError
		resp, err := a.http.R().
			SetContext(ctx).
			SetPathParam("id", requestID).
			SetBody(completeRequestPayload{
				ExitCode:   exitCode,
				DurationMS: durationMS,
			}).
			SetError(&errResp).
			Post("/v1/requests/{id}/complete")
		if err != nil {
			lastErr = fmt.Errorf("report command completion for access request %s: %w", requestID, err)
			continue
		}
		switch {
		case resp.StatusCode() == http.StatusOK:
			return nil
		case resp.StatusCode() == http.StatusConflict && errResp.Error == "already_completed":
			// The result was recorded (possibly by an earlier attempt whose
			// acknowledgement was lost). Idempotent: do not report it again.
			return nil
		case resp.StatusCode() >= 500:
			lastErr = errors.New(errResp.format(resp.StatusCode()))
			continue
		default:
			return errors.New(errResp.format(resp.StatusCode()))
		}
	}
	return lastErr
}

func (a *brokerAPI) ListApprovals(ctx context.Context, status string) ([]accessRequestResponse, error) {
	var okResp listApprovalsPayload
	var errResp brokerAPIError

	req := a.http.R().
		SetContext(ctx).
		SetResult(&okResp).
		SetError(&errResp)
	if trimmed := strings.TrimSpace(status); trimmed != "" {
		req.SetQueryParam("status", trimmed)
	}
	resp, err := req.Get("/v1/approvals")
	if err != nil {
		return nil, fmt.Errorf("list approvals from broker: %w", err)
	}
	if resp.StatusCode() != http.StatusOK {
		return nil, errors.New(errResp.format(resp.StatusCode()))
	}
	if okResp.Approvals == nil {
		return []accessRequestResponse{}, nil
	}
	return okResp.Approvals, nil
}

func (a *brokerAPI) GetApproval(ctx context.Context, requestID string) (*accessRequestResponse, error) {
	var okResp accessRequestResponse
	var errResp brokerAPIError

	resp, err := a.http.R().
		SetContext(ctx).
		SetPathParam("id", requestID).
		SetResult(&okResp).
		SetError(&errResp).
		Get("/v1/approvals/{id}")
	if err != nil {
		return nil, fmt.Errorf("get approval %s from broker: %w", requestID, err)
	}
	if resp.StatusCode() != http.StatusOK {
		return nil, errors.New(errResp.format(resp.StatusCode()))
	}
	return &okResp, nil
}

func (a *brokerAPI) ApproveRequest(ctx context.Context, requestID string, body decisionPayload) (*accessRequestResponse, error) {
	var okResp accessRequestResponse
	var errResp brokerAPIError

	resp, err := a.http.R().
		SetContext(ctx).
		SetPathParam("id", requestID).
		SetBody(body).
		SetResult(&okResp).
		SetError(&errResp).
		Post("/v1/approvals/{id}/approve")
	if err != nil {
		return nil, fmt.Errorf("approve access request %s: %w", requestID, err)
	}
	if resp.StatusCode() != http.StatusOK {
		return nil, errors.New(errResp.format(resp.StatusCode()))
	}
	return &okResp, nil
}

func (a *brokerAPI) DenyRequest(ctx context.Context, requestID string, note string) (*accessRequestResponse, error) {
	var okResp accessRequestResponse
	var errResp brokerAPIError

	resp, err := a.http.R().
		SetContext(ctx).
		SetPathParam("id", requestID).
		SetBody(decisionPayload{Note: note}).
		SetResult(&okResp).
		SetError(&errResp).
		Post("/v1/approvals/{id}/deny")
	if err != nil {
		return nil, fmt.Errorf("deny access request %s: %w", requestID, err)
	}
	if resp.StatusCode() != http.StatusOK {
		return nil, errors.New(errResp.format(resp.StatusCode()))
	}
	return &okResp, nil
}

func (a *brokerAPI) ListAgentLeases(ctx context.Context) ([]leaseResponse, error) {
	var okResp listLeasesPayload
	var errResp brokerAPIError

	resp, err := a.http.R().
		SetContext(ctx).
		SetResult(&okResp).
		SetError(&errResp).
		Get("/v1/agent/leases")
	if err != nil {
		return nil, fmt.Errorf("list active agent leases from broker: %w", err)
	}
	if resp.StatusCode() != http.StatusOK {
		return nil, errors.New(errResp.format(resp.StatusCode()))
	}
	if okResp.Leases == nil {
		return []leaseResponse{}, nil
	}
	return okResp.Leases, nil
}

func (a *brokerAPI) ListLeases(ctx context.Context, agentFilter string, activeOnly bool) ([]leaseResponse, error) {
	var okResp listLeasesPayload
	var errResp brokerAPIError

	req := a.http.R().
		SetContext(ctx).
		SetResult(&okResp).
		SetError(&errResp)
	if trimmed := strings.TrimSpace(agentFilter); trimmed != "" {
		req.SetQueryParam("agent", trimmed)
	}
	if activeOnly {
		req.SetQueryParam("active_only", "true")
	}

	resp, err := req.Get("/v1/leases")
	if err != nil {
		return nil, fmt.Errorf("list leases from broker: %w", err)
	}
	if resp.StatusCode() != http.StatusOK {
		return nil, errors.New(errResp.format(resp.StatusCode()))
	}
	if okResp.Leases == nil {
		return []leaseResponse{}, nil
	}
	return okResp.Leases, nil
}

func (a *brokerAPI) RevokeLease(ctx context.Context, leaseID string) (*leaseResponse, error) {
	var okResp leaseResponse
	var errResp brokerAPIError

	resp, err := a.http.R().
		SetContext(ctx).
		SetPathParam("id", leaseID).
		SetResult(&okResp).
		SetError(&errResp).
		Post("/v1/leases/{id}/revoke")
	if err != nil {
		return nil, fmt.Errorf("revoke lease %s on broker: %w", leaseID, err)
	}
	if resp.StatusCode() != http.StatusOK {
		return nil, errors.New(errResp.format(resp.StatusCode()))
	}
	return &okResp, nil
}

func (a *brokerAPI) CreateAgent(ctx context.Context, name string, tags []string) (*adminAgentResponse, error) {
	if tags == nil {
		tags = []string{}
	}
	var okResp adminAgentResponse
	var errResp brokerAPIError

	resp, err := a.http.R().
		SetContext(ctx).
		SetBody(createAgentPayload{Name: name, Tags: tags}).
		SetResult(&okResp).
		SetError(&errResp).
		Post("/v1/admin/agents")
	if err != nil {
		return nil, fmt.Errorf("create agent on broker: %w", err)
	}
	if resp.StatusCode() != http.StatusCreated {
		return nil, errors.New(errResp.format(resp.StatusCode()))
	}
	return &okResp, nil
}

func (a *brokerAPI) ListAgents(ctx context.Context) ([]adminAgentResponse, error) {
	var okResp listAgentsPayload
	var errResp brokerAPIError

	resp, err := a.http.R().
		SetContext(ctx).
		SetResult(&okResp).
		SetError(&errResp).
		Get("/v1/admin/agents")
	if err != nil {
		return nil, fmt.Errorf("list agents from broker: %w", err)
	}
	if resp.StatusCode() != http.StatusOK {
		return nil, errors.New(errResp.format(resp.StatusCode()))
	}
	if okResp.Agents == nil {
		return []adminAgentResponse{}, nil
	}
	return okResp.Agents, nil
}

func (a *brokerAPI) RevokeAgent(ctx context.Context, id string) (*adminAgentResponse, error) {
	var okResp adminAgentResponse
	var errResp brokerAPIError

	resp, err := a.http.R().
		SetContext(ctx).
		SetPathParam("id", id).
		SetResult(&okResp).
		SetError(&errResp).
		Post("/v1/admin/agents/{id}/revoke")
	if err != nil {
		return nil, fmt.Errorf("revoke agent %s on broker: %w", id, err)
	}
	if resp.StatusCode() != http.StatusOK {
		return nil, errors.New(errResp.format(resp.StatusCode()))
	}
	return &okResp, nil
}

func formatPollWait(d time.Duration) string {
	if d%time.Second == 0 {
		return fmt.Sprintf("%ds", int(d/time.Second))
	}
	return d.String()
}

type adminSecretsPayload struct {
	Secrets []local.Metadata `json:"secrets"`
}

func (a *brokerAPI) ListAdminSecrets(ctx context.Context, namespace, query string) ([]local.Metadata, error) {
	var result adminSecretsPayload
	err := a.adminSecretRequest(ctx, http.MethodGet, "/v1/admin/secrets", url.Values{"namespace": {namespace}, "q": {query}}, nil, &result)
	if err != nil {
		return nil, err
	}
	if result.Secrets == nil {
		result.Secrets = []local.Metadata{}
	}
	return result.Secrets, nil
}

func (a *brokerAPI) GetAdminSecret(ctx context.Context, ref string) (*local.Metadata, error) {
	var result local.Metadata
	if err := a.adminSecretRequest(ctx, http.MethodGet, "/v1/admin/secrets/item", url.Values{"ref": {ref}}, nil, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

func (a *brokerAPI) SetAdminSecret(ctx context.Context, entry local.Entry) (*local.Result, error) {
	var result local.Result
	if err := a.adminSecretRequest(ctx, http.MethodPut, "/v1/admin/secrets/item", nil, entry, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

func (a *brokerAPI) DeleteAdminSecret(ctx context.Context, ref string, expectedVersion int64) (*local.Result, error) {
	var result local.Result
	query := url.Values{"ref": {ref}, "expected_version": {strconv.FormatInt(expectedVersion, 10)}}
	if err := a.adminSecretRequest(ctx, http.MethodDelete, "/v1/admin/secrets/item", query, nil, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

func (a *brokerAPI) RevealAdminSecret(ctx context.Context, ref, purpose string) (*local.RevealResult, error) {
	var result local.RevealResult
	body := struct {
		SecretRef string `json:"secret_ref"`
		Purpose   string `json:"purpose"`
	}{SecretRef: ref, Purpose: purpose}
	if err := a.adminSecretRequest(ctx, http.MethodPost, "/v1/admin/secrets/reveal", nil, body, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

func (a *brokerAPI) ImportAdminSecrets(ctx context.Context, entries []local.Entry, dryRun bool) (*local.BatchResult, error) {
	var result local.BatchResult
	body := struct {
		Entries []local.Entry `json:"entries"`
		DryRun  bool          `json:"dry_run"`
	}{Entries: entries, DryRun: dryRun}
	if err := a.adminSecretRequest(ctx, http.MethodPost, "/v1/admin/secrets/import", nil, body, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

func (a *brokerAPI) adminSecretRequest(ctx context.Context, method, path string, query url.Values, body, result any) error {
	req := a.http.R().SetContext(ctx)
	if query != nil {
		req.SetQueryParamsFromValues(query)
	}
	if body != nil {
		req.SetBody(body)
	}
	resp, err := req.Execute(method, path)
	if err != nil {
		// Transport errors can contain request/response plaintext.
		return errors.New("secret management request failed")
	}
	defer clear(resp.Body())
	if resp.StatusCode() != http.StatusOK && resp.StatusCode() != http.StatusCreated {
		if resp.StatusCode() == http.StatusServiceUnavailable {
			return errors.New("broker returned HTTP 503; audit or storage is unavailable and a change may have committed")
		}
		return fmt.Errorf("secret management request rejected (HTTP %d)", resp.StatusCode())
	}
	if err := json.Unmarshal(resp.Body(), result); err != nil {
		return errors.New("broker returned an invalid secret management response")
	}
	return nil
}
