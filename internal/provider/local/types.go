package local

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/store"
)

var (
	ErrInvalidInput     = errors.New("invalid local secret input")
	ErrConflict         = errors.New("local secret version conflict")
	ErrLocked           = errors.New("local provider is locked")
	ErrCorrupt          = errors.New("local secret ciphertext is invalid")
	ErrTOTPExpiry       = fmt.Errorf("%w: TOTP expiry is out of range", ErrCorrupt)
	ErrAuditUnavailable = errors.New("local audit delivery unavailable; operation may have committed")
	ErrStorage          = errors.New("local secret storage unavailable")
)

const (
	KindSecret = "secret"
	KindTOTP   = "totp"
)

type Options struct {
	Path       string
	Key        []byte
	Namespaces []string
	Clock      clock.Clock
}

type Actor struct {
	Type     store.AuditActorType
	ID       string
	Source   string
	ClientIP string
}

type AuditSink func(context.Context, store.CreateAuditEventParams) error

type Metadata struct {
	SecretRef string    `json:"secret_ref"`
	Namespace string    `json:"namespace"`
	Key       string    `json:"key"`
	Kind      string    `json:"kind"`
	Version   int64     `json:"version"`
	UpdatedAt time.Time `json:"updated_at"`
}

type Entry struct {
	SecretRef       string `json:"secret_ref"`
	Kind            string `json:"kind"`
	Value           string `json:"value"`
	ExpectedVersion *int64 `json:"expected_version,omitempty"`
}

type Result struct {
	OperationID     string `json:"operation_id"`
	SecretRef       string `json:"secret_ref"`
	Kind            string `json:"kind,omitempty"`
	Result          string `json:"result"`
	PreviousVersion int64  `json:"previous_version"`
	Version         int64  `json:"version"`
}

type BatchResult struct {
	OperationID string   `json:"operation_id"`
	DryRun      bool     `json:"dry_run"`
	Entries     []Result `json:"entries"`
	Created     int      `json:"created"`
	Updated     int      `json:"updated"`
	Unchanged   int      `json:"unchanged"`
}

type RevealResult struct {
	OperationID string     `json:"operation_id"`
	SecretRef   string     `json:"secret_ref"`
	Kind        string     `json:"kind"`
	Version     int64      `json:"version"`
	Value       string     `json:"value,omitempty"`
	Code        string     `json:"code,omitempty"`
	ValidUntil  *time.Time `json:"valid_until,omitempty"`
}

var EventTypes = []string{
	"secret.initialized", "secret.unlocked", "secret.locked", "secret.listed", "secret.metadata",
	"secret.created", "secret.updated", "secret.unchanged", "secret.deleted", "secret.revealed",
	"secret.copy_requested", "secret.totp_generated", "secret.import_preview", "secret.imported",
	"secret.import_entry", "secret.access_rejected", "secret.operation_failed", "secret.redemption_failed",
}
