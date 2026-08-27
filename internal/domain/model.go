package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"
)

type Algorithm string

const (
	AlgorithmRandom        Algorithm = "random"
	AlgorithmDeterministic Algorithm = "deterministic"
	AlgorithmFormat        Algorithm = "format_preserving"
	AlgorithmHMAC          Algorithm = "hmac"
)

type TokenStatus string

const (
	TokenActive  TokenStatus = "active"
	TokenRevoked TokenStatus = "revoked"
)

type Tenant struct {
	ID, Name  string
	CreatedAt time.Time
	Active    bool
}
type Namespace struct {
	ID, TenantID, Name string
	CreatedAt          time.Time
	Frozen             bool
}
type FieldProfile struct {
	ID, Name, Charset string
	Length            int
	Luhn              bool
	Mask              string
}
type TokenPolicy struct {
	ID, NamespaceID, Name string
	Algorithm             Algorithm
	Reversible            bool
	CollisionDomain       string
	ProfileID             string
	KeyID                 string
	MaxTTL                time.Duration
	RequirePurpose        bool
	CreatedAt             time.Time
	Enabled               bool
}
type KeyVersion struct {
	ID, KeyID string
	Version   int
	Material  []byte
	CreatedAt time.Time
	RetireAt  *time.Time
	Active    bool
}
type TokenRecord struct {
	ID, NamespaceID, PolicyID, Ciphertext, Digest, OriginalHash string
	KeyVersion                                                  int
	Status                                                      TokenStatus
	CreatedAt, ExpiresAt                                        time.Time
	Metadata                                                    map[string]string
}
type DetokenizationRequest struct {
	ID, TokenID, NamespaceID, Purpose, Requester, Approver string
	CreatedAt, ExpiresAt, ApprovedAt                       *time.Time
	Consumed                                               bool
}
type BatchJob struct {
	ID, NamespaceID, PolicyID           string
	Total, Processed, Succeeded, Failed int
	Status                              string
	IdempotencyKey                      string
	Errors                              []string
	CreatedAt, UpdatedAt                time.Time
}
type Incident struct {
	ID, NamespaceID, Reason string
	Frozen                  bool
	CreatedAt               *time.Time
	ResolvedAt              *time.Time
}

func (i *Incident) Resolve(at time.Time) {
	i.ResolvedAt = &at
}

func (i Incident) Active() bool {
	return i.Frozen
}

var (
	ErrNotFound     = errors.New("resource not found")
	ErrInvalid      = errors.New("invalid request")
	ErrRevoked      = errors.New("token revoked")
	ErrExpired      = errors.New("authorization expired")
	ErrUnauthorized = errors.New("authorization denied")
	ErrFrozen       = errors.New("namespace frozen")
	ErrCollision    = errors.New("token collision")
)

func HashValue(v string) string          { h := sha256.Sum256([]byte(v)); return hex.EncodeToString(h[:]) }
func NormalizeNamespace(v string) string { return strings.ToLower(strings.TrimSpace(v)) }

type MemoryStore struct {
	Mu         sync.RWMutex
	Tenants    map[string]Tenant
	Namespaces map[string]Namespace
	Policies   map[string]TokenPolicy
	Profiles   map[string]FieldProfile
	Keys       map[string][]KeyVersion
	Tokens     map[string]TokenRecord
	ByDigest   map[string]string
	Requests   map[string]DetokenizationRequest
	Jobs       map[string]BatchJob
	Incidents  map[string]Incident
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{Tenants: map[string]Tenant{}, Namespaces: map[string]Namespace{}, Policies: map[string]TokenPolicy{}, Profiles: map[string]FieldProfile{}, Keys: map[string][]KeyVersion{}, Tokens: map[string]TokenRecord{}, ByDigest: map[string]string{}, Requests: map[string]DetokenizationRequest{}, Jobs: map[string]BatchJob{}, Incidents: map[string]Incident{}}
}
