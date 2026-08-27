package httpapi

import (
	"context"
	"encoding/json"
	"example.com/privacy-tokenization-service/internal/domain"
	"example.com/privacy-tokenization-service/internal/service"
	"example.com/privacy-tokenization-service/internal/transport"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type Server struct {
	svc          *service.Service
	srv          *http.Server
	tokenizeCall func(context.Context, service.TokenizeRequest) (service.TokenizeResponse, error)
}

func New(s *service.Service, addr string) *Server {
	h := http.NewServeMux()
	x := &Server{svc: s, tokenizeCall: s.Tokenize}
	h.HandleFunc("/healthz", x.health)
	h.HandleFunc("/readyz", x.health)
	h.HandleFunc("/api/v1/tokenize", x.tokenize)
	h.HandleFunc("/api/v1/detokenization-requests", x.request)
	h.HandleFunc("/api/v1/detokenization-requests/", x.approveOrResolve)
	h.HandleFunc("/api/v1/tokens/", x.tokenActions)
	h.HandleFunc("/api/v1/keys/", x.rotate)
	h.HandleFunc("/api/v1/audit", x.audit)
	x.srv = &http.Server{Addr: addr, Handler: logging(h), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second}
	return x
}
func (s *Server) Start() error                       { return s.srv.ListenAndServe() }
func (s *Server) Shutdown(ctx context.Context) error { return s.srv.Shutdown(ctx) }
func write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func decode(r *http.Request, v any) error {
	return json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20)).Decode(v)
}
func (s *Server) health(w http.ResponseWriter, r *http.Request) { write(w, 200, s.svc.Health()) }
func (s *Server) tokenize(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		write(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var in struct{ NamespaceID, PolicyID, Value, IdempotencyKey, Actor, Purpose string }
	if e := decode(r, &in); e != nil {
		writeErr(w, transport.Wrap("decode tokenization request", fmt.Errorf("%v: %v", domain.ErrInvalid, e)))
		return
	}
	o, e := s.tokenizeCall(r.Context(), service.TokenizeRequest{NamespaceID: in.NamespaceID, PolicyID: in.PolicyID, Value: in.Value, IdempotencyKey: in.IdempotencyKey, Actor: in.Actor, Purpose: in.Purpose})
	if e != nil {
		writeErr(w, transport.Wrap("tokenize", e))
		return
	}
	write(w, 200, o)
}
func (s *Server) request(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		write(w, 405, map[string]string{"error": "method not allowed"})
		return
	}
	var in struct{ TokenID, NamespaceID, Purpose, Requester string }
	if e := decode(r, &in); e != nil {
		write(w, 400, map[string]string{"error": "invalid json"})
		return
	}
	o, e := s.svc.CreateRequest(in.TokenID, in.NamespaceID, in.Purpose, in.Requester)
	if e != nil {
		writeErr(w, e)
		return
	}
	write(w, 201, o)
}
func (s *Server) approveOrResolve(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 4 {
		write(w, 404, nil)
		return
	}
	id := parts[3]
	if len(parts) >= 5 && parts[4] == "approve" {
		var in struct{ Approver string }
		if e := decode(r, &in); e != nil {
			write(w, 400, map[string]string{"error": "invalid json"})
			return
		}
		if e := s.svc.ApproveRequest(id, in.Approver); e != nil {
			writeErr(w, e)
			return
		}
		write(w, 200, map[string]string{"status": "approved"})
		return
	}
	if len(parts) >= 5 && parts[4] == "resolve" {
		var in struct{ Actor string }
		_ = decode(r, &in)
		v, e := s.svc.Detokenize(r.Context(), id, in.Actor)
		if e != nil {
			writeErr(w, e)
			return
		}
		write(w, 200, map[string]string{"value": v})
		return
	}
	write(w, 404, nil)
}
func (s *Server) tokenActions(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		write(w, 405, nil)
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) != 5 || parts[4] != "revoke" {
		write(w, 404, nil)
		return
	}
	if e := s.svc.Revoke(parts[3]); e != nil {
		writeErr(w, e)
		return
	}
	write(w, 200, map[string]string{"status": "revoked"})
}
func (s *Server) rotate(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) != 5 || parts[4] != "rotate" {
		write(w, 404, nil)
		return
	}
	v, e := s.svc.Rotate(parts[3])
	if e != nil {
		writeErr(w, e)
		return
	}
	write(w, 200, map[string]any{"key": parts[3], "version": v})
}
func (s *Server) audit(w http.ResponseWriter, r *http.Request) {
	write(w, 200, map[string]any{"events": s.svc.Audit.List(), "stats": s.svc.Stats()})
}
func writeErr(w http.ResponseWriter, e error) {
	status, code := transport.Classify(fmt.Errorf("%s", e))
	write(w, status, transport.ErrorResponse{Code: code, Message: e.Error()})
}
func logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { next.ServeHTTP(w, r) })
}
