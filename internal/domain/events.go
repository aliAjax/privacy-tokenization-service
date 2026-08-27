package domain

import (
	"errors"
	"time"
)

type EventType string

const (
	TokenCreated      EventType = "token.created"
	TokenRevokedEvent EventType = "token.revoked"
	KeyRotated        EventType = "key.rotated"
	IncidentFrozen    EventType = "incident.frozen"
	LeaseRenewed      EventType = "lease.renewed"
)

var ErrInvalidFenceEvent = errors.New("invalid lease fence event")

type DomainEvent struct {
	ID          string
	Type        EventType
	AggregateID string
	OccurredAt  time.Time
	Attributes  map[string]string
}

func (e DomainEvent) ValidateFence(resource, owner string, fence uint64) error {
	if e.Type != LeaseRenewed || e.AggregateID != resource {
		return ErrInvalidFenceEvent
	}
	return nil
}
