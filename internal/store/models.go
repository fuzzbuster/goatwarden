package store

import "time"

// AccessRequestMode distinguishes CLI execution requests from direct programmatic API requests.
type AccessRequestMode string

const (
	AccessRequestModeCLI AccessRequestMode = "cli"
	AccessRequestModeAPI AccessRequestMode = "api"
)

// AccessRequestStatus represents the lifecycle state of an Access Request.
type AccessRequestStatus string

const (
	AccessRequestStatusPending  AccessRequestStatus = "pending"
	AccessRequestStatusApproved AccessRequestStatus = "approved"
	AccessRequestStatusDenied   AccessRequestStatus = "denied"
	AccessRequestStatusExpired  AccessRequestStatus = "expired"
	AccessRequestStatusConsumed AccessRequestStatus = "consumed"
)

// ApprovalSource records why this request was approved, independently of Grant mode.
type ApprovalSource string

const (
	ApprovalHuman      ApprovalSource = "human"
	ApprovalPolicy     ApprovalSource = "policy"
	ApprovalLeaseReuse ApprovalSource = "lease_reuse"
)

// GrantMode identifies whether a Grant is single-use (one_shot) or time-bounded reusable (lease).
type GrantMode string

const (
	GrantModeOneShot GrantMode = "one_shot"
	GrantModeLease   GrantMode = "lease"
)

// AuditActorType classifies who initiated an Audit Event.
type AuditActorType string

const (
	AuditActorTypeAgent    AuditActorType = "agent"
	AuditActorTypeApprover AuditActorType = "approver"
	AuditActorTypeSystem   AuditActorType = "system"
)

// Agent is the pure domain persistence model for an authenticated Agent.
type Agent struct {
	ID        string
	Name      string
	Tags      []string
	KeyPrefix string
	KeyHash   string
	RevokedAt *time.Time
	CreatedAt time.Time
}

// Grant is the pure domain persistence model for an authorization Grant.
type Grant struct {
	ID                  string
	RequestID           string
	AgentID             string
	AgentName           string
	Mode                GrantMode
	ScopeSecretRefs     []string
	ScopeCommandPattern *string
	MaxUses             int
	RemainingUses       int
	ExpiresAt           time.Time
	ConsumedAt          *time.Time
	RevokedAt           *time.Time
	CreatedAt           time.Time
}

// AccessRequest is the pure domain persistence model for an Agent's Access Request.
type AccessRequest struct {
	ID             string
	AgentID        string
	Agent          *Agent
	SecretRefs     []string
	Mode           AccessRequestMode
	Command        []string
	Action         *string
	Reason         *string
	Status         AccessRequestStatus
	ApprovalSource ApprovalSource
	ApproverID     *string
	DecisionNote   *string
	ClientIP       string
	RiskLevel      string
	RiskReasons    []string
	ExpiresAt      time.Time
	DecidedAt      *time.Time
	RedeemedAt     *time.Time
	ReportWait     time.Duration
	ExitCode       *int
	DurationMS     *int64
	CompletedAt    *time.Time
	MatchedGrantID *string
	CreatedAt      time.Time
	LatestGrant    *Grant
}

// AuditEvent is the pure domain persistence model for an immutable Audit Event.
type AuditEvent struct {
	ID              string
	EventType       string
	ActorType       AuditActorType
	ActorID         string
	RequestID       *string
	GrantID         *string
	SecretRefs      []string
	CommandOrAction *string
	Reason          *string
	Decision        *string
	ExitCode        *int
	DurationMS      *int64
	ClientIP        *string
	Metadata        map[string]any
	Seq             *int64
	PrevHash        string
	EventHash       string
	CreatedAt       time.Time
}

// AuditChainVerification reports the result of verifying the Audit Event hash chain.
type AuditChainVerification struct {
	Valid         bool   `json:"valid"`
	TotalEvents   int    `json:"total_events"`
	CheckedEvents int    `json:"checked_events"`
	HeadHash      string `json:"head_hash,omitempty"`
	BrokenEventID string `json:"broken_event_id,omitempty"`
	BrokenSeq     int64  `json:"broken_seq,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

// MigrationRecord describes a schema migration applied to the database.
type MigrationRecord struct {
	Version   int
	Name      string
	AppliedAt time.Time
}

// CreateAgentParams holds fields required to insert a new Agent.
type CreateAgentParams struct {
	ID        string
	Name      string
	Tags      []string
	KeyPrefix string
	KeyHash   string
	CreatedAt time.Time
}

// CreateAccessRequestParams holds fields required to insert a new Access Request.
type CreateAccessRequestParams struct {
	ID             string
	AgentID        string
	SecretRefs     []string
	Mode           AccessRequestMode
	Command        []string
	Action         *string
	Reason         *string
	Status         AccessRequestStatus
	ApprovalSource ApprovalSource
	ApproverID     *string
	ClientIP       string
	RiskLevel      string
	RiskReasons    []string
	ExpiresAt      time.Time
	DecidedAt      *time.Time
	MatchedGrantID *string
	CreatedAt      time.Time
}

// LeaseFilter controls querying Lease Grants.
type LeaseFilter struct {
	Agent      string
	ActiveOnly bool
	Now        time.Time
}

// NotificationMessage records an IM message/card sent for a pending Access Request
// so that terminal state transitions can update all delivered cards across channels.
type NotificationMessage struct {
	ID        string
	RequestID string
	Channel   string
	TargetID  string
	MessageID string
	CreatedAt time.Time
}

// CreateGrantParams holds fields required to insert a new Grant.
type CreateGrantParams struct {
	ID                  string
	RequestID           string
	AgentID             string
	Mode                GrantMode
	ScopeSecretRefs     []string
	ScopeCommandPattern *string
	MaxUses             int
	RemainingUses       int
	ExpiresAt           time.Time
	CreatedAt           time.Time
}

// CreateAuditEventParams holds fields required to insert an immutable Audit Event.
type CreateAuditEventParams struct {
	ID              string
	EventType       string
	ActorType       AuditActorType
	ActorID         string
	RequestID       *string
	GrantID         *string
	SecretRefs      []string
	CommandOrAction *string
	Reason          *string
	Decision        *string
	ExitCode        *int
	DurationMS      *int64
	ClientIP        *string
	Metadata        map[string]any
	CreatedAt       time.Time
}

// AuditQueryFilter specifies filtering and pagination parameters for querying Audit Events.
type AuditQueryFilter struct {
	Agent      string
	SecretRef  string
	EventTypes []string
	RequestID  string
	From       *time.Time
	To         *time.Time
	Limit      int
	Offset     int
}

// AuditQueryResult returns a page of matching Audit Events and total match count.
type AuditQueryResult struct {
	Events []*AuditEvent
	Total  int
}
