package domain

import (
	"errors"
	"fmt"
	"strconv"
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

// ValidateFence confirms that a lease-renewal event pertains to the given
// resource, owner and fence token. The owner and fence are read from the
// event's Attributes ("owner", "fence") and matched exactly, so an audit
// fence event cannot be attributed to a different actor than the one that
// actually renewed the lease.
func (e DomainEvent) ValidateFence(resource, owner string, fence uint64) error {
	if e.Type != LeaseRenewed || e.AggregateID != resource {
		return ErrInvalidFenceEvent
	}
	eventOwner := e.Attributes["owner"]
	eventFence, err := strconv.ParseUint(e.Attributes["fence"], 10, 64)
	if err != nil {
		return ErrInvalidFenceEvent
	}
	if eventOwner != owner || eventFence != fence {
		return ErrInvalidFenceEvent
	}
	return nil
}

var _ = fmt.Sprintf

