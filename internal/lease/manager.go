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
	mu     sync.Mutex
	leases map[string]Lease
	next   uint64
	now    func() time.Time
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
	m.mu.Lock()
	defer m.mu.Unlock()
	current, ok := m.leases[resource]
	if !ok || current.Owner != owner {
		return Lease{}, ErrLost
	}
	if current.Fence != fence {
		return Lease{}, ErrStaleFence
	}
	if !current.Expires.After(m.now()) {
		return Lease{}, ErrLost
	}
	current.Expires = m.now().UTC().Add(ttl)
	m.leases[resource] = current
	return current, nil
}

func (m *Manager) Release(resource, owner string, fence uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	current, ok := m.leases[resource]
	if !ok || current.Owner != owner {
		return ErrLost
	}
	if current.Fence != fence {
		return ErrStaleFence
	}
	delete(m.leases, resource)
	return nil
}

func (m *Manager) Validate(resource string, fence uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	current, ok := m.leases[resource]
	if !ok || !current.Expires.After(m.now()) {
		return ErrLost
	}
	if current.Fence != fence {
		return ErrStaleFence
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
