package authorization

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"sync"
	"time"
)

// Decision is independent of transport details so alternate providers can be used.
type Decision struct {
	Allowed   bool
	Reason    string
	ExpiresAt time.Time
	Claims    map[string]string
}

type Request struct {
	TenantID    string
	NamespaceID string
	Actor       string
	Action      string
	ResourceID  string
	Purpose     string
	Nonce       string
}

type Port interface {
	Authorize(context.Context, Request) (Decision, error)
	ConsumeNonce(context.Context, string, time.Time) error
}

type Role string

const (
	RoleTokenizer Role = "tokenizer"
	RoleRequester Role = "detokenization_requester"
	RoleApprover  Role = "detokenization_approver"
	RoleResolver  Role = "detokenization_resolver"
	RoleKeyAdmin  Role = "key_admin"
	RoleAuditor   Role = "auditor"
)

var ErrReplay = errors.New("authorization replay detected")

type MemoryAuthorizer struct {
	mu       sync.Mutex
	roles    map[string]map[Role]bool
	nonces   map[string]time.Time
	secret   []byte
	purposes map[string]bool
}

func NewMemoryAuthorizer(secret []byte) *MemoryAuthorizer {
	return &MemoryAuthorizer{
		roles:  make(map[string]map[Role]bool),
		nonces: make(map[string]time.Time),
		secret: append([]byte(nil), secret...),
		purposes: map[string]bool{
			"support": true, "fraud_review": true,
			"migration": true, "break_glass": true,
		},
	}
}

func (a *MemoryAuthorizer) Grant(actor string, roles ...Role) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.roles[actor] == nil {
		a.roles[actor] = make(map[Role]bool)
	}
	for _, role := range roles {
		a.roles[actor][role] = true
	}
}

func (a *MemoryAuthorizer) Revoke(actor string, role Role) {
	a.mu.Lock()
	defer a.mu.Unlock()
	delete(a.roles[actor], role)
}

func (a *MemoryAuthorizer) Authorize(_ context.Context, req Request) (Decision, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if req.Actor == "" || req.NamespaceID == "" || req.Action == "" {
		return Decision{Reason: "required authorization context missing"}, nil
	}
	if !a.purposes[strings.ToLower(req.Purpose)] && req.Action != "audit.read" {
		return Decision{Reason: "purpose is not registered"}, nil
	}
	required, ok := roleForAction(req.Action)
	if !ok {
		return Decision{Reason: "action is not recognized"}, nil
	}
	if !a.roles[req.Actor][required] {
		return Decision{Reason: "actor lacks required role"}, nil
	}
	exp := time.Now().UTC().Add(2 * time.Minute)
	return Decision{Allowed: true, Reason: "policy matched", ExpiresAt: exp,
		Claims: map[string]string{"role": string(required), "scope": req.NamespaceID}}, nil
}

func roleForAction(action string) (Role, bool) {
	switch action {
	case "token.create", "batch.tokenize":
		return RoleTokenizer, true
	case "detokenization.request":
		return RoleRequester, true
	case "detokenization.approve":
		return RoleApprover, true
	case "detokenization.resolve":
		return RoleResolver, true
	case "key.rotate", "key.retire":
		return RoleKeyAdmin, true
	case "audit.read":
		return RoleAuditor, true
	default:
		return "", false
	}
}

func (a *MemoryAuthorizer) ConsumeNonce(_ context.Context, nonce string, expires time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now().UTC()
	for key, deadline := range a.nonces {
		if now.After(deadline) {
			delete(a.nonces, key)
		}
	}
	if _, found := a.nonces[nonce]; found {
		return ErrReplay
	}
	if expires.Before(now) {
		return errors.New("authorization already expired")
	}
	a.nonces[nonce] = expires
	return nil
}

func (a *MemoryAuthorizer) Sign(req Request, expires time.Time) string {
	values := []string{req.TenantID, req.NamespaceID, req.Actor, req.Action,
		req.ResourceID, req.Purpose, req.Nonce, expires.UTC().Format(time.RFC3339Nano)}
	h := hmac.New(sha256.New, a.secret)
	_, _ = h.Write([]byte(strings.Join(values, "\x00")))
	return hex.EncodeToString(h.Sum(nil))
}

func (a *MemoryAuthorizer) Verify(req Request, expires time.Time, signature string) bool {
	expected := a.Sign(req, expires)
	return hmac.Equal([]byte(expected), []byte(signature))
}

func (a *MemoryAuthorizer) Actors(role Role) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]string, 0)
	for actor, roles := range a.roles {
		if roles[role] {
			out = append(out, actor)
		}
	}
	sort.Strings(out)
	return out
}
