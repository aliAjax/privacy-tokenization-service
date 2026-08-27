package domain

import "time"

type EventType string

const (
	TokenCreated      EventType = "token.created"
	TokenRevokedEvent EventType = "token.revoked"
	KeyRotated        EventType = "key.rotated"
	IncidentFrozen    EventType = "incident.frozen"
)

type DomainEvent struct {
	ID          string
	Type        EventType
	AggregateID string
	OccurredAt  time.Time
	Attributes  map[string]string
}
