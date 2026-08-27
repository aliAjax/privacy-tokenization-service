package repository

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"example.com/privacy-tokenization-service/internal/domain"
)

func TestPutSerializesConcurrentAccess(t *testing.T) {
	s := domain.NewMemoryStore()
	m := NewMemoryTokens(s)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			<-start
			_ = m.Put(context.Background(), domain.TokenRecord{ID: fmt.Sprintf("tok_%d", n)})
		}(i)
	}
	close(start)
	wg.Wait()
	if len(s.Tokens) != 8 {
		t.Fatalf("expected 8 tokens, got %d", len(s.Tokens))
	}
}

func TestRevokeSerializesConcurrentAccess(t *testing.T) {
	s := domain.NewMemoryStore()
	for i := 0; i < 8; i++ {
		s.Tokens[fmt.Sprintf("tok_%d", i)] = domain.TokenRecord{ID: fmt.Sprintf("tok_%d", i), Status: domain.TokenActive}
	}
	m := NewMemoryTokens(s)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			<-start
			_ = m.Revoke(context.Background(), fmt.Sprintf("tok_%d", n))
		}(i)
	}
	close(start)
	wg.Wait()
	for i := 0; i < 8; i++ {
		if s.Tokens[fmt.Sprintf("tok_%d", i)].Status != domain.TokenRevoked {
			t.Fatalf("token tok_%d was not revoked", i)
		}
	}
}

func TestGetSerializesConcurrentAccess(t *testing.T) {
	s := domain.NewMemoryStore()
	s.Tokens["tok_1"] = domain.TokenRecord{ID: "tok_1", Status: domain.TokenActive}
	m := NewMemoryTokens(s)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			<-start
			if n%2 == 0 {
				_, _ = m.Get(context.Background(), "tok_1")
			} else {
				_ = m.Put(context.Background(), domain.TokenRecord{ID: "tok_1", Status: domain.TokenActive})
			}
		}(i)
	}
	close(start)
	wg.Wait()
}

func TestFindDigestSerializesConcurrentAccess(t *testing.T) {
	s := domain.NewMemoryStore()
	s.ByDigest["d1"] = "tok_1"
	s.Tokens["tok_1"] = domain.TokenRecord{ID: "tok_1", Status: domain.TokenActive}
	m := NewMemoryTokens(s)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			<-start
			if n%2 == 0 {
				_, _ = m.FindDigest(context.Background(), "d1")
			} else {
				_ = m.Put(context.Background(), domain.TokenRecord{ID: "tok_1", Status: domain.TokenActive})
			}
		}(i)
	}
	close(start)
	wg.Wait()
}
