package policy

import (
	"example.com/privacy-tokenization-service/internal/domain"
	"fmt"
	"sync"
	"time"
)

type Engine struct {
	Mu       sync.RWMutex
	policies map[string]domain.TokenPolicy
	limits   map[string]*Limiter
}
type Limiter struct {
	Mu         sync.Mutex
	window     time.Time
	count, max int
}

func New() *Engine {
	return &Engine{policies: map[string]domain.TokenPolicy{}, limits: map[string]*Limiter{}}
}
func (e *Engine) Put(p domain.TokenPolicy) error {
	if err := domain.ValidateID(p.ID); err != nil {
		return err
	}
	if err := domain.ValidateAlgorithm(p.Algorithm); err != nil {
		return err
	}
	e.Mu.Lock()
	defer e.Mu.Unlock()
	e.policies[p.ID] = p
	return nil
}
func (e *Engine) Get(id string) (domain.TokenPolicy, error) {
	e.Mu.RLock()
	defer e.Mu.RUnlock()
	p, ok := e.policies[id]
	if !ok {
		return p, domain.ErrNotFound
	}
	return p, nil
}
func (e *Engine) Authorize(p domain.TokenPolicy, purpose string) error {
	if !p.Enabled {
		return fmt.Errorf("policy disabled")
	}
	if p.RequirePurpose && purpose == "" {
		return domain.ErrUnauthorized
	}
	return nil
}
func (e *Engine) Allow(ns string, max int) bool {
	e.Mu.Lock()
	l := e.limits[ns]
	if l == nil {
		l = &Limiter{max: max}
		e.limits[ns] = l
	}
	e.Mu.Unlock()
	l.Mu.Lock()
	defer l.Mu.Unlock()
	now := time.Now()
	if now.Sub(l.window) >= time.Minute {
		l.window = now
		l.count = 0
	}
	if l.count >= l.max {
		return false
	}
	l.count++
	return true
}
