package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"example.com/privacy-tokenization-service/internal/audit"
	"example.com/privacy-tokenization-service/internal/crypto"
	"example.com/privacy-tokenization-service/internal/domain"
	"example.com/privacy-tokenization-service/internal/policy"
	"fmt"
	"time"
)

type Service struct {
	Store    *domain.MemoryStore
	Keys     crypto.KeyProvider
	Policies *policy.Engine
	Audit    *audit.Logger
}
type TokenizeRequest struct{ NamespaceID, PolicyID, Value, IdempotencyKey, Actor, Purpose string }
type TokenizeResponse struct {
	TokenID, Token string
	Algorithm      domain.Algorithm
	KeyVersion     int
	Digest         string
}

func New(st *domain.MemoryStore, k crypto.KeyProvider, p *policy.Engine, a *audit.Logger) *Service {
	return &Service{Store: st, Keys: k, Policies: p, Audit: a}
}
func (s *Service) Tokenize(ctx context.Context, r TokenizeRequest) (TokenizeResponse, error) {
	var out TokenizeResponse
	if r.NamespaceID == "" || r.PolicyID == "" || r.Value == "" {
		return out, domain.ErrInvalid
	}
	s.Store.Mu.RLock()
	ns, ok := s.Store.Namespaces[r.NamespaceID]
	pol, pok := s.Store.Policies[r.PolicyID]
	prof := s.Store.Profiles[pol.ProfileID]
	s.Store.Mu.RUnlock()
	if !ok || !pok {
		return out, domain.ErrNotFound
	}
	if ns.Frozen {
		return out, domain.ErrFrozen
	}
	if e := s.Policies.Authorize(pol, r.Purpose); e != nil {
		return out, e
	}
	if e := domain.ValidateValue(r.Value, prof); e != nil {
		return out, e
	}
	if r.IdempotencyKey != "" {
		s.Store.Mu.RLock()
		for _, t := range s.Store.Tokens {
			if t.Metadata["idem"] == r.IdempotencyKey {
				s.Store.Mu.RUnlock()
				return TokenizeResponse{TokenID: t.ID, Token: t.ID, Algorithm: pol.Algorithm, KeyVersion: t.KeyVersion, Digest: t.Digest}, nil
			}
		}
		s.Store.Mu.RUnlock()
	}
	if e := s.Keys.(*crypto.MemoryKeyProvider).Ensure(pol.KeyID); e != nil {
		return out, e
	}
	ver, key, e := s.Keys.Current(pol.KeyID)
	if e != nil {
		return out, e
	}
	token, err := s.makeToken(pol, prof, key, r.Value)
	if err != nil {
		return out, err
	}
	digest := hash(r.Value)
	id := "tok_" + newID()
	rec := domain.TokenRecord{ID: id, NamespaceID: r.NamespaceID, PolicyID: r.PolicyID, Ciphertext: token, Digest: digest, OriginalHash: digest, KeyVersion: ver, Status: domain.TokenActive, CreatedAt: time.Now().UTC(), Metadata: map[string]string{"idem": r.IdempotencyKey, "purpose": r.Purpose}}
	if pol.Reversible {
		rec.Ciphertext, err = crypto.Encrypt(key, r.Value)
		if err != nil {
			return out, err
		}
	}
	s.Store.Mu.Lock()
	if old, exists := s.Store.ByDigest[r.NamespaceID+":"+digest]; exists && !pol.Reversible {
		s.Store.Mu.Unlock()
		return TokenizeResponse{TokenID: old, Token: old, Algorithm: pol.Algorithm, KeyVersion: ver, Digest: digest}, nil
	}
	s.Store.Tokens[id] = rec
	s.Store.ByDigest[r.NamespaceID+":"+digest] = id
	s.Store.Mu.Unlock()
	s.Audit.Append(audit.Event{ID: newID(), Action: "tokenize", NamespaceID: r.NamespaceID, Actor: r.Actor, Purpose: r.Purpose, Resource: id, Success: true})
	return TokenizeResponse{TokenID: id, Token: id, Algorithm: pol.Algorithm, KeyVersion: ver, Digest: digest}, nil
}
func (s *Service) makeToken(p domain.TokenPolicy, prof domain.FieldProfile, key []byte, value string) (string, error) {
	switch p.Algorithm {
	case domain.AlgorithmRandom:
		return "r_" + newID(), nil
	case domain.AlgorithmDeterministic:
		return "d_" + crypto.HMAC(key, p.CollisionDomain+":"+value), nil
	case domain.AlgorithmHMAC:
		return "h_" + crypto.HMAC(key, value), nil
	case domain.AlgorithmFormat:
		return crypto.FormatToken(key, p.CollisionDomain, value, prof.Luhn)
	default:
		return "", domain.ErrInvalid
	}
}
func (s *Service) Detokenize(ctx context.Context, reqID, actor string) (string, error) {
	now := time.Now().UTC()
	s.Store.Mu.Lock()
	req, ok := s.Store.Requests[reqID]
	if !ok {
		s.Store.Mu.Unlock()
		return "", domain.ErrNotFound
	}
	if req.Consumed || req.ExpiresAt == nil || now.After(*req.ExpiresAt) {
		s.Store.Mu.Unlock()
		return "", domain.ErrExpired
	}
	if req.ApprovedAt == nil || req.Approver == "" || req.Approver == actor {
		s.Store.Mu.Unlock()
		return "", domain.ErrUnauthorized
	}
	tok, ok := s.Store.Tokens[req.TokenID]
	if !ok {
		s.Store.Mu.Unlock()
		return "", domain.ErrNotFound
	}
	if tok.Status == domain.TokenRevoked {
		s.Store.Mu.Unlock()
		return "", domain.ErrRevoked
	}
	pol := s.Store.Policies[tok.PolicyID]
	s.Store.Mu.Unlock()
	if !pol.Reversible {
		return "", domain.ErrUnauthorized
	}
	key, e := s.Keys.Get(pol.KeyID, tok.KeyVersion)
	if e != nil {
		return "", e
	}
	plain, e := crypto.Decrypt(key, tok.Ciphertext)
	if e != nil {
		return "", e
	}
	s.Store.Mu.Lock()
	req.Consumed = true
	s.Store.Requests[reqID] = req
	s.Store.Mu.Unlock()
	s.Audit.Append(audit.Event{ID: newID(), Action: "detokenize", NamespaceID: req.NamespaceID, Actor: actor, Purpose: req.Purpose, Resource: req.TokenID, Success: true})
	return plain, nil
}
func (s *Service) CreateRequest(tokenID, ns, purpose, requester string) (domain.DetokenizationRequest, error) {
	if tokenID == "" || purpose == "" || requester == "" {
		return domain.DetokenizationRequest{}, domain.ErrInvalid
	}
	id := "dtr_" + newID()
	exp := time.Now().UTC().Add(5 * time.Minute)
	r := domain.DetokenizationRequest{ID: id, TokenID: tokenID, NamespaceID: ns, Purpose: purpose, Requester: requester, ExpiresAt: &exp}
	s.Store.Mu.Lock()
	s.Store.Requests[id] = r
	s.Store.Mu.Unlock()
	s.Audit.Append(audit.Event{ID: newID(), Action: "detokenize_request", NamespaceID: ns, Actor: requester, Purpose: purpose, Resource: tokenID, Success: true})
	return r, nil
}
func (s *Service) ApproveRequest(id, approver string) error {
	s.Store.Mu.Lock()
	defer s.Store.Mu.Unlock()
	r, ok := s.Store.Requests[id]
	if !ok {
		return domain.ErrNotFound
	}
	if r.Approver != "" {
		return domain.ErrUnauthorized
	}
	now := time.Now().UTC()
	r.Approver = approver
	r.ApprovedAt = &now
	s.Store.Requests[id] = r
	return nil
}
func (s *Service) Revoke(id string) error {
	s.Store.Mu.Lock()
	defer s.Store.Mu.Unlock()
	t, ok := s.Store.Tokens[id]
	if !ok {
		return domain.ErrNotFound
	}
	t.Status = domain.TokenRevoked
	s.Store.Tokens[id] = t
	s.Audit.Append(audit.Event{ID: newID(), Action: "revoke", NamespaceID: t.NamespaceID, Resource: id, Success: true})
	return nil
}
func (s *Service) Rotate(keyID string) (int, error) { return s.Keys.Rotate(keyID) }
func hash(v string) string                          { h := sha256.Sum256([]byte(v)); return hex.EncodeToString(h[:]) }
func (s *Service) Seed() {
	now := time.Now().UTC()
	s.Store.Mu.Lock()
	defer s.Store.Mu.Unlock()
	s.Store.Tenants["tenant_demo"] = domain.Tenant{ID: "tenant_demo", Name: "Demo", CreatedAt: now, Active: true}
	s.Store.Namespaces["ns_demo"] = domain.Namespace{ID: "ns_demo", TenantID: "tenant_demo", Name: "default", CreatedAt: now}
	s.Store.Profiles["card"] = domain.FieldProfile{ID: "card", Name: "Card", Charset: "0123456789", Length: 16, Luhn: true}
	p := domain.TokenPolicy{ID: "policy_card", NamespaceID: "ns_demo", Name: "Card FPE", Algorithm: domain.AlgorithmFormat, Reversible: true, CollisionDomain: "cards", ProfileID: "card", KeyID: "kms-demo", MaxTTL: time.Hour, RequirePurpose: true, CreatedAt: now, Enabled: true}
	s.Store.Policies[p.ID] = p
	s.Policies.Put(p)
	_ = s.Keys.(*crypto.MemoryKeyProvider).Ensure("kms-demo")
}
func (s *Service) Health() map[string]any {
	return map[string]any{"status": "ok", "time": time.Now().UTC()}
}
func (s *Service) Stats() map[string]int {
	s.Store.Mu.RLock()
	defer s.Store.Mu.RUnlock()
	return map[string]int{"tokens": len(s.Store.Tokens), "requests": len(s.Store.Requests), "audit": len(s.Audit.List())}
}

var _ = fmt.Sprintf

func newID() string {
	b := make([]byte, 16)
	if _, e := rand.Read(b); e != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
