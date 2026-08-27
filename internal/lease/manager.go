package lease

import (
	"errors"
	"sync"
	"time"
)

var (
	ErrHeld       = errors.New("lease held by another owner")
	ErrLost       = errors.New("lease ownership lost")
	ErrStaleFence = errors.New("stale fencing token")
)

type Lease struct {
	Resource string
	Owner    string
	Fence    uint64
	Expires  time.Time
}

type Manager struct {
	mu           sync.Mutex
	leases       map[string]Lease
	next         uint64
	now          func() time.Time
	beforeCommit func()
}

func NewManager() *Manager {
	return &Manager{leases: make(map[string]Lease), now: time.Now}
}

func (m *Manager) Acquire(resource, owner string, ttl time.Duration) (Lease, error) {
	if resource == "" || owner == "" || ttl <= 0 {
		return Lease{}, errors.New("invalid lease request")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now().UTC()
	if current, ok := m.leases[resource]; ok && current.Expires.After(now) && current.Owner != owner {
		return Lease{}, ErrHeld
	}
	m.next++
	created := Lease{Resource: resource, Owner: owner, Fence: m.next, Expires: now.Add(ttl)}
	m.leases[resource] = created
	return created, nil
}

func (m *Manager) Renew(resource, owner string, fence uint64, ttl time.Duration) (Lease, error) {
	if resource == "" || owner == "" || ttl <= 0 {
		return Lease{}, errors.New("invalid lease request")
	}
	m.mu.Lock()
	current, ok := m.leases[resource]
	m.mu.Unlock()
	if !ok || current.Owner != owner || current.Fence != fence {
		return Lease{}, ErrLost
	}
	if !current.Expires.After(m.now()) {
		return Lease{}, ErrLost
	}
	if m.beforeCommit != nil {
		m.beforeCommit()
	}
	// Compare-and-swap: the lease may have lapsed and been handed off to a
	// new owner during the commit seam. Only commit if this caller's fence
	// still owns the resource.
	m.mu.Lock()
	defer m.mu.Unlock()
	fresh, ok := m.leases[resource]
	if !ok || fresh.Owner != owner || fresh.Fence != fence {
		return Lease{}, ErrLost
	}
	fresh.Expires = m.now().UTC().Add(ttl)
	m.leases[resource] = fresh
	return fresh, nil
}

func (m *Manager) Release(resource, owner string, fence uint64) error {
	m.mu.Lock()
	current, ok := m.leases[resource]
	m.mu.Unlock()
	if !ok || current.Owner != owner || current.Fence != fence {
		return ErrLost
	}
	if m.beforeCommit != nil {
		m.beforeCommit()
	}
	// Compare-and-swap: a handoff during the seam changed the fence. Only
	// delete the lease if this caller still owns it.
	m.mu.Lock()
	defer m.mu.Unlock()
	fresh, ok := m.leases[resource]
	if !ok || fresh.Owner != owner || fresh.Fence != fence {
		return ErrLost
	}
	delete(m.leases, resource)
	return nil
}

func (m *Manager) Validate(resource string, fence uint64) error {
	m.mu.Lock()
	current, ok := m.leases[resource]
	m.mu.Unlock()
	if !ok || !current.Expires.After(m.now()) {
		return ErrLost
	}
	if current.Fence != fence {
		return ErrStaleFence
	}
	if m.beforeCommit != nil {
		m.beforeCommit()
	}
	// Re-validate: the fence must still own the resource after the seam.
	m.mu.Lock()
	defer m.mu.Unlock()
	fresh, ok := m.leases[resource]
	if !ok || !fresh.Expires.After(m.now()) || fresh.Fence != fence {
		return ErrLost
	}
	return nil
}

func (m *Manager) Snapshot() []Lease {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	out := make([]Lease, 0, len(m.leases))
	for key, item := range m.leases {
		if item.Expires.After(now) {
			out = append(out, item)
		} else {
			delete(m.leases, key)
		}
	}
	return out
}
