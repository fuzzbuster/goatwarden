package notifier

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-resty/resty/v2"
)

const defaultNotifierTimeout = 5 * time.Second

// PendingRequest carries non-secret Access Request metadata and the full Web
// approval link delivered to outbound Notifiers.
type PendingRequest struct {
	RequestID   string    `json:"request_id"`
	AgentID     string    `json:"agent_id"`
	AgentName   string    `json:"agent_name"`
	AgentTags   []string  `json:"agent_tags,omitempty"`
	SecretRefs  []string  `json:"secret_refs"`
	Mode        string    `json:"mode"`
	Command     []string  `json:"command,omitempty"`
	Action      string    `json:"action,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	ClientIP    string    `json:"client_ip,omitempty"`
	RiskLevel   string    `json:"risk_level,omitempty"`
	RiskReasons []string  `json:"risk_reasons,omitempty"`
	ApprovalURL string    `json:"approval_url"`
	ExpiresAt   time.Time `json:"expires_at"`
	CreatedAt   time.Time `json:"created_at"`
}

// Notifier delivers an approval alert for a pending Access Request over a
// single outbound notification channel.
type Notifier interface {
	Name() string
	Notify(ctx context.Context, req PendingRequest) error
}

// TimeoutProvider is optionally implemented by Notifiers that configure their own
// per-channel delivery timeout overriding the Dispatcher default.
type TimeoutProvider interface {
	Timeout() time.Duration
}

// BuildApprovalURL returns the Web approval page link for an Access Request.
func BuildApprovalURL(externalURL, requestID string) string {
	base := strings.TrimRight(strings.TrimSpace(externalURL), "/")
	path := "/approvals/" + url.PathEscape(strings.TrimSpace(requestID))
	if base == "" {
		return path
	}
	return base + path
}

// CommandOrAction formats either the CLI argv command or API action summary.
func CommandOrAction(req PendingRequest) string {
	if req.Mode == "cli" || len(req.Command) > 0 {
		return strings.Join(req.Command, " ")
	}
	return req.Action
}

func validateHTTPURL(raw, fieldName string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%s is required", fieldName)
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", fmt.Errorf("%s must be a valid http or https URL", fieldName)
	}
	return trimmed, nil
}

func newRestyClient(httpClient *http.Client, timeout time.Duration) *resty.Client {
	if timeout <= 0 {
		timeout = defaultNotifierTimeout
	}
	var rc *resty.Client
	if httpClient != nil {
		rc = resty.NewWithClient(httpClient)
	} else {
		rc = resty.New()
	}
	rc.SetTimeout(timeout)
	return rc
}
