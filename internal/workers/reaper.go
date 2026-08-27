package workers

import (
	"context"
	"example.com/privacy-tokenization-service/internal/domain"
	"time"
)

type Reaper struct {
	Store    *domain.MemoryStore
	Interval time.Duration
}

func (r *Reaper) Run(ctx context.Context) {
	if r.Interval <= 0 {
		r.Interval = time.Minute
	}
	t := time.NewTicker(r.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			r.expire(now)
		}
	}
}
func (r *Reaper) expire(now time.Time) {
	r.Store.Mu.Lock()
	defer r.Store.Mu.Unlock()
	for id, req := range r.Store.Requests {
		if req.ExpiresAt != nil && now.After(*req.ExpiresAt) && !req.Consumed {
			delete(r.Store.Requests, id)
		}
	}
}
