package lease

import (
	"errors"
	"example.com/privacy-tokenization-service/internal/domain"
	"strconv"
	"testing"
	"time"
)

func TestRenewCannotRestorePreviousOwnerAfterHandoff(t *testing.T) {
	manager, oldLease, now := handoffFixture(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	manager.beforeCommit = func() {
		close(entered)
		<-release
	}
	result := make(chan error, 1)
	go func() {
		_, err := manager.Renew(oldLease.Resource, oldLease.Owner, oldLease.Fence, time.Minute)
		result <- err
	}()
	<-entered
	*now = now.Add(2 * time.Minute)
	next, err := manager.Acquire(oldLease.Resource, "new-worker", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-result; !errors.Is(err, ErrLost) {
		t.Fatalf("old renew error = %v, want lease lost", err)
	}
	assertCurrentLease(t, manager, next)
}

func TestReleaseCannotDeleteReplacementLease(t *testing.T) {
	manager, oldLease, now := handoffFixture(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	manager.beforeCommit = func() {
		close(entered)
		<-release
	}
	result := make(chan error, 1)
	go func() {
		result <- manager.Release(oldLease.Resource, oldLease.Owner, oldLease.Fence)
	}()
	<-entered
	*now = now.Add(2 * time.Minute)
	next, err := manager.Acquire(oldLease.Resource, "replacement", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-result; !errors.Is(err, ErrLost) {
		t.Fatalf("old release error = %v, want lease lost", err)
	}
	assertCurrentLease(t, manager, next)
}

func TestFenceValidationObservesHandoffAndEventIdentity(t *testing.T) {
	manager, oldLease, now := handoffFixture(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	manager.beforeCommit = func() {
		close(entered)
		<-release
	}
	result := make(chan error, 1)
	go func() {
		result <- manager.Validate(oldLease.Resource, oldLease.Fence)
	}()
	<-entered
	*now = now.Add(2 * time.Minute)
	next, err := manager.Acquire(oldLease.Resource, "event-worker", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	close(release)
	if err := <-result; err == nil {
		t.Fatal("old fence remained valid after handoff")
	}
	event := domain.DomainEvent{
		Type:        domain.LeaseRenewed,
		AggregateID: next.Resource,
		Attributes: map[string]string{
			"owner": next.Owner,
			"fence": strconv.FormatUint(next.Fence, 10),
		},
	}
	if err := event.ValidateFence(next.Resource, "old-worker", oldLease.Fence); !errors.Is(err, domain.ErrInvalidFenceEvent) {
		t.Fatalf("mismatched fence event accepted: %v", err)
	}
}

func handoffFixture(t *testing.T) (*Manager, Lease, *time.Time) {
	t.Helper()
	manager := NewManager()
	now := time.Date(2026, 8, 27, 12, 0, 0, 0, time.UTC)
	manager.now = func() time.Time { return now }
	oldLease, err := manager.Acquire("token-vault", "old-worker", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return manager, oldLease, &now
}

func assertCurrentLease(t *testing.T, manager *Manager, want Lease) {
	t.Helper()
	manager.beforeCommit = nil
	leases := manager.Snapshot()
	if len(leases) != 1 || leases[0].Owner != want.Owner || leases[0].Fence != want.Fence {
		t.Fatalf("current leases = %#v, want %#v", leases, want)
	}
}
