package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/spf13/cobra"
)

const (
	envBrokerURL     = "GOATWARDEN_URL"
	envAgentToken    = "GOATWARDEN_TOKEN"
	envApproverToken = "GOATWARDEN_APPROVER_TOKEN"

	defaultHTTPTimeout = 35 * time.Second
	defaultPollWait    = 20 * time.Second
)

var (
	errPolicyDenied = errors.New("access request denied by policy")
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
	Error   string `json:"error"`
	Message string `json:"message"`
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

type accessRequestResponse struct {
	ID           string    `json:"id"`
	Status       string    `json:"status"`
	SecretRefs   []string  `json:"secret_refs"`
	Mode         string    `json:"mode"`
	Command      []string  `json:"command,omitempty"`
	Reason       *string   `json:"reason,omitempty"`
	ApproverID   *string   `json:"approver_id,omitempty"`
	DecisionNote *string   `json:"decision_note,omitempty"`
	ExpiresAt    time.Time `json:"expires_at"`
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
	http *resty.Client
}

func newBrokerAPI(brokerURL, agentKey string) *brokerAPI {
	r := resty.New().
		SetBaseURL(strings.TrimRight(brokerURL, "/")).
		SetHeader("Authorization", "Bearer "+agentKey).
		SetHeader("Accept", "application/json").
		SetTimeout(defaultHTTPTimeout)
	return &brokerAPI{http: r}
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
	if resp.StatusCode() == http.StatusForbidden {
		msg := strings.TrimSpace(errResp.Message)
		if msg != "" && !strings.EqualFold(msg, errPolicyDenied.Error()) {
			return nil, fmt.Errorf("%w: %s", errPolicyDenied, msg)
		}
		return nil, errPolicyDenied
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
	if resp.StatusCode() != http.StatusOK {
		return nil, errors.New(errResp.format(resp.StatusCode()))
	}
	if okResp.Secrets == nil {
		return map[string]string{}, nil
	}
	return okResp.Secrets, nil
}

func (a *brokerAPI) CompleteAccessRequest(ctx context.Context, requestID string, exitCode int, durationMS int64) error {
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
		return fmt.Errorf("report command completion for access request %s: %w", requestID, err)
	}
	if resp.StatusCode() != http.StatusOK {
		return errors.New(errResp.format(resp.StatusCode()))
	}
	return nil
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
