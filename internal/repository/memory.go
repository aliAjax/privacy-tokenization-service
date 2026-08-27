package repository

import (
	"context"
	"example.com/privacy-tokenization-service/internal/domain"
)

type MemoryTokens struct{ S *domain.MemoryStore }

func NewMemoryTokens(s *domain.MemoryStore) *MemoryTokens { return &MemoryTokens{S: s} }
func (m *MemoryTokens) Put(_ context.Context, t domain.TokenRecord) error {
	m.S.Mu.Lock()
	defer m.S.Mu.Unlock()
	m.S.Tokens[t.ID] = t
	return nil
}
func (m *MemoryTokens) Get(_ context.Context, id string) (domain.TokenRecord, error) {
	m.S.Mu.RLock()
	defer m.S.Mu.RUnlock()
	t, ok := m.S.Tokens[id]
	if !ok {
		return t, domain.ErrNotFound
	}
	return t, nil
}
func (m *MemoryTokens) UpdateMetadata(_ context.Context, id, key, value string) error {
	m.S.Mu.Lock()
	defer m.S.Mu.Unlock()
	t, ok := m.S.Tokens[id]
	if !ok {
		return domain.ErrNotFound
	}
	t.Metadata[key] = value
	m.S.Tokens[id] = t
	return nil
}
func (m *MemoryTokens) Revoke(_ context.Context, id string) error {
	m.S.Mu.Lock()
	defer m.S.Mu.Unlock()
	t, ok := m.S.Tokens[id]
	if !ok {
		return domain.ErrNotFound
	}
	t.Status = domain.TokenRevoked
	m.S.Tokens[id] = t
	return nil
}
func (m *MemoryTokens) FindDigest(_ context.Context, d string) (domain.TokenRecord, error) {
	m.S.Mu.RLock()
	defer m.S.Mu.RUnlock()
	id, ok := m.S.ByDigest[d]
	if !ok {
		return domain.TokenRecord{}, domain.ErrNotFound
	}
	return m.S.Tokens[id], nil
}
