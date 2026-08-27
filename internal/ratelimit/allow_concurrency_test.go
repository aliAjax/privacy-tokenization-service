package ratelimit

import (
	"sync"
	"testing"
	"time"
)

func TestAllowSerializesConcurrentAccess(t *testing.T) {
	l := New(50, time.Minute)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 100; j++ {
				l.Allow("key")
			}
		}()
	}
	close(start)
	wg.Wait()
	if got := l.windows["key"].Count; got > l.Limit {
		t.Fatalf("window count %d exceeds limit %d", got, l.Limit)
	}
}

func TestSnapshotSerializesConcurrentAccess(t *testing.T) {
	l := New(50, time.Minute)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 100; j++ {
				l.Allow("key")
				_ = l.Snapshot()
			}
		}()
	}
	close(start)
	wg.Wait()
	if got := l.windows["key"].Count; got > l.Limit {
		t.Fatalf("window count %d exceeds limit %d", got, l.Limit)
	}
}

func TestResetSerializesConcurrentAccess(t *testing.T) {
	l := New(50, time.Minute)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 100; j++ {
				l.Allow("key")
				l.Reset("key")
			}
		}()
	}
	close(start)
	wg.Wait()
}
