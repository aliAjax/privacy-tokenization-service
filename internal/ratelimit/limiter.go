package ratelimit

import (
	"context"
	"errors"
	"sync"
	"time"
)

var ErrExceeded = errors.New("rate limit exceeded")

type Bucket struct {
	Started time.Time
	Count   int
}
type Limiter struct {
	mu      sync.Mutex
	windows map[string]Bucket
	Limit   int
	Window  time.Duration
}

func New(limit int, window time.Duration) *Limiter {
	if limit < 1 {
		limit = 1
	}
	if window <= 0 {
		window = time.Minute
	}
	return &Limiter{windows: map[string]Bucket{}, Limit: limit, Window: window}
}
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	b := l.windows[key]
	if now.Sub(b.Started) >= l.Window {
		b = Bucket{Started: now}
	}
	if b.Count >= l.Limit {
		l.windows[key] = b
		return false
	}
	b.Count++
	l.windows[key] = b
	return true
}
func (l *Limiter) Wait(ctx context.Context, key string) error {
	t := time.NewTicker(10 * time.Millisecond)
	defer t.Stop()
	for {
		if l.Allow(key) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}
func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.windows, key)
}
func (l *Limiter) Snapshot() map[string]Bucket {
	l.mu.Lock()
	defer l.mu.Unlock()
	o := map[string]Bucket{}
	for k, v := range l.windows {
		o[k] = v
	}
	return o
}
