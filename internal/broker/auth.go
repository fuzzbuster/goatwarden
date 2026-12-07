package broker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/goatwarden/goatwarden/internal/store"
)

const agentKeyPrefix = "gw_ag_"

type approverEntry struct {
	id          string
	tokenDigest [sha256.Size]byte
}

// AuthenticateApprover verifies an Approver token in constant time and returns
// the matching Approver ID if valid.
func (s *Service) AuthenticateApprover(token string) (string, bool) {
	if token == "" {
		return "", false
	}
	providedDigest := sha256.Sum256([]byte(token))

	matchedID := ""
	for _, a := range s.approvers {
		if subtle.ConstantTimeCompare(providedDigest[:], a.tokenDigest[:]) == 1 {
			matchedID = a.id
		}
	}
	if matchedID == "" {
		return "", false
	}
	return matchedID, true
}

// AuthenticateAgent resolves an Agent API key in constant time, rejecting unknown
// or revoked keys with ErrUnauthorized / ErrAgentRevoked.
func (s *Service) AuthenticateAgent(ctx context.Context, apiKey string) (*store.Agent, error) {
	if apiKey == "" {
		return nil, ErrUnauthorized
	}
	keyHash := hashSecret(apiKey)
	ag, err := s.store.GetAgentByKeyHash(ctx, keyHash)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrUnauthorized
		}
		return nil, fmt.Errorf("lookup agent: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(ag.KeyHash), []byte(keyHash)) != 1 {
		return nil, ErrUnauthorized
	}
	if ag.RevokedAt != nil {
		return nil, ErrAgentRevoked
	}
	return ag, nil
}

func generateAgentKey() (plaintext string, prefix string, keyHash string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", "", fmt.Errorf("generate random key: %w", err)
	}
	plaintext = agentKeyPrefix + hex.EncodeToString(buf)
	prefix = plaintext[:14]
	keyHash = hashSecret(plaintext)
	return plaintext, prefix, keyHash, nil
}

func hashSecret(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
