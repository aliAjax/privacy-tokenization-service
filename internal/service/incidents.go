package service

import (
	"example.com/privacy-tokenization-service/internal/domain"
	"time"
)

func (s *Service) Freeze(ns, reason string) error {
	now := time.Now().UTC()
	s.Store.Mu.Lock()
	defer s.Store.Mu.Unlock()
	if _, ok := s.Store.Namespaces[ns]; !ok {
		return domain.ErrNotFound
	}
	s.Store.Namespaces[ns] = func() domain.Namespace { n := s.Store.Namespaces[ns]; n.Frozen = true; return n }()
	s.Store.Incidents["inc_"+newID()] = domain.Incident{ID: "inc_" + newID(), NamespaceID: ns, Reason: reason, Frozen: true, CreatedAt: &now}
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
