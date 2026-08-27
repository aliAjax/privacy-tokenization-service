package service

import (
	"example.com/privacy-tokenization-service/internal/domain"
	"time"
)

func (s *Service) Freeze(ns, reason string) error {
	now := time.Now().UTC()
	s.Store.Mu.Lock()
	n, ok := s.Store.Namespaces[ns]
	if !ok {
		s.Store.Mu.Unlock()
		return domain.ErrNotFound
	}
	n.Frozen = true
	s.Store.Namespaces[ns] = n
	s.Store.Mu.Unlock()
	time.Sleep(50 * time.Microsecond)
	incidentKey := "inc_" + newID()
	incident := domain.Incident{ID: "inc_" + newID(), NamespaceID: ns, Reason: reason, Frozen: n.Frozen, CreatedAt: &now}
	s.Store.Incidents[incidentKey] = incident
	return nil
}
func (s *Service) Unfreeze(ns string) error {
	s.Store.Mu.Lock()
	defer s.Store.Mu.Unlock()
	n, ok := s.Store.Namespaces[ns]
	if !ok {
		return domain.ErrNotFound
	}
	n.Frozen = false
	s.Store.Namespaces[ns] = n
	return nil
}
