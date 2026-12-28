package store

import (
	"context"
	"time"
)

// Repository defines persistence operations usable both directly on a Store
// and inside an atomic write transaction passed to Store.RunInTx.
type Repository interface {
	// Agents
	CreateAgent(ctx context.Context, params CreateAgentParams) (*Agent, error)
	GetAgentByID(ctx context.Context, id string) (*Agent, error)
	GetAgentByKeyHash(ctx context.Context, keyHash string) (*Agent, error)
	ListAgents(ctx context.Context) ([]*Agent, error)
	// RevokeAgent marks an Agent revoked if not already revoked, returning the
	// current Agent state and whether this call transitioned it from active to revoked.
	RevokeAgent(ctx context.Context, id string, revokedAt time.Time) (*Agent, bool, error)

	// Access Requests
	CreateAccessRequest(ctx context.Context, params CreateAccessRequestParams) (*AccessRequest, error)
	GetAccessRequest(ctx context.Context, id string) (*AccessRequest, error)
	GetOwnedAccessRequest(ctx context.Context, id, agentID string) (*AccessRequest, error)
	ListAccessRequests(ctx context.Context, status *AccessRequestStatus) ([]*AccessRequest, error)
	ListDuePendingRequestIDs(ctx context.Context, now time.Time) ([]string, error)
	CountPendingAccessRequestsByAgent(ctx context.Context, agentID string, now time.Time) (int, error)
	CASExpireAccessRequest(ctx context.Context, id string, now time.Time) (bool, error)
	CASDecideAccessRequest(
		ctx context.Context,
		id string,
		targetStatus AccessRequestStatus,
		approverID string,
		note *string,
		now time.Time,
	) (bool, error)
	CASReopenPolicyApproval(ctx context.Context, id string) (bool, error)
	CASConsumeAccessRequest(ctx context.Context, id string, now time.Time, reportWait time.Duration) (bool, error)
	CASMarkAccessRequestCompleted(ctx context.Context, id, agentID string, completedAt time.Time, exitCode int, durationMS int64) (bool, error)

	// Grants & Leases
	CreateGrant(ctx context.Context, params CreateGrantParams) (*Grant, error)
	GetGrantByID(ctx context.Context, grantID string) (*Grant, error)
	GetLatestGrantForRequest(ctx context.Context, requestID, agentID string) (*Grant, error)
	ListActiveLeaseGrantsByAgent(ctx context.Context, agentID string, now time.Time) ([]*Grant, error)
	ListLeaseGrants(ctx context.Context, filter LeaseFilter) ([]*Grant, error)
	CASConsumeGrantUse(ctx context.Context, grantID string, now time.Time) (bool, error)
	CASRevokeGrant(ctx context.Context, grantID string, revokedAt time.Time) (*Grant, bool, error)

	// Notification Messages (cross-channel IM card sync)
	RecordNotificationMessage(ctx context.Context, msg NotificationMessage) error
	ListNotificationMessagesByRequest(ctx context.Context, requestID string) ([]*NotificationMessage, error)

	// Audit Events
	CreateAuditEvent(ctx context.Context, params CreateAuditEventParams) (*AuditEvent, error)
	QueryAuditEvents(ctx context.Context, filter AuditQueryFilter) (*AuditQueryResult, error)
	VerifyAuditChain(ctx context.Context) (*AuditChainVerification, error)
}

// Store is the top-level persistence boundary for the Goatwarden Broker.
type Store interface {
	Repository
	// RunInTx executes fn inside an atomic write transaction (BEGIN IMMEDIATE on SQLite).
	// Returning a non-nil error rolls back the transaction.
	RunInTx(ctx context.Context, fn func(ctx context.Context, tx Repository) error) error
	// AppliedMigrations returns the ordered list of versioned schema migrations applied.
	AppliedMigrations(ctx context.Context) ([]MigrationRecord, error)
	Close() error
}
