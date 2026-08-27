package main

import (
	"context"
	"example.com/privacy-tokenization-service/internal/audit"
	"example.com/privacy-tokenization-service/internal/crypto"
	"example.com/privacy-tokenization-service/internal/domain"
	"example.com/privacy-tokenization-service/internal/policy"
	"example.com/privacy-tokenization-service/internal/service"
	"example.com/privacy-tokenization-service/internal/transport/httpapi"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	st := domain.NewMemoryStore()
	kp := crypto.NewMemoryKeyProvider()
	pe := policy.New()
	al := audit.New()
	svc := service.New(st, kp, pe, al)
	svc.Seed()
	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = ":8080"
	}
	srv := httpapi.New(svc, addr)
	go func() {
		if e := srv.Start(); e != nil && e.Error() != "http: Server closed" {
			log.Fatal(e)
		}
	}()
	log.Printf("privacy tokenization service listening on %s", addr)
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGINT, syscall.SIGTERM)
	<-c
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}
