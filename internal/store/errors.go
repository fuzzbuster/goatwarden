package store

import "errors"

var (
	// ErrNotFound indicates a requested record does not exist in persistence.
	ErrNotFound = errors.New("store: not found")
	// ErrConflict indicates a uniqueness or state-transition constraint conflict.
	ErrConflict = errors.New("store: conflict")
)
