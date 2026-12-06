// SPDX-License-Identifier: AGPL-3.0-only
// Repository: https://github.com/OldNGrumpy/ManageMyPrem

// Package enrollapi is the enrollment listener (LLD Server 3.2, 5.1; default :8444): server-auth TLS only (no client
// certificate), POST /v1/enroll and GET /v1/enroll/{id}, rate-limited per source IP. Its certificate comes from the
// same server TLS CA as the agent listener, so the installer pin covers first contact (D4, D21).
package enrollapi

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"mmp/common/proto"
	"mmp/server/internal/enroll"
)

// MaxWait is the longest a poll waits for its certificate (like GET /v1/work).
const MaxWait = 55

// Server is the enrollment listener.
type Server struct {
	Svc        *enroll.Service
	Log        *log.Logger
	RatePerMin int // per source IP; default 10 (5.1)
	// Recovery reports recovery mode (11.4): enrollment answers 503; nil means never.
	Recovery func(context.Context) bool

	mu   sync.Mutex
	hits map[string][]time.Time
}

// maxTrackedIPs bounds the per-address rate limit state held in memory.
const maxTrackedIPs = 10000

func (s *Server) allow(ip string) bool {
	limit := s.RatePerMin
	if limit <= 0 {
		limit = 10
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hits == nil {
		s.hits = map[string][]time.Time{}
	}
	now := time.Now()
	if _, ok := s.hits[ip]; !ok && len(s.hits) >= maxTrackedIPs {
		// Bounded memory against many source addresses: drop the addresses with no request in the last minute. If
		// that isn't enough, a new address is refused (fail closed): clearing the table would reset the limit of the
		// addresses already limited.
		for k, ts := range s.hits {
			if len(ts) == 0 || now.Sub(ts[len(ts)-1]) >= time.Minute {
				delete(s.hits, k)
			}
		}
		if len(s.hits) >= maxTrackedIPs {
			return false
		}
	}
	keep := s.hits[ip][:0]
	for _, t := range s.hits[ip] {
		if now.Sub(t) < time.Minute {
			keep = append(keep, t)
		}
	}
	if len(keep) >= limit {
		s.hits[ip] = keep
		return false
	}
	s.hits[ip] = append(keep, now)
	return true
}

func sourceIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, proto.Error{Error: code, Message: msg})
}

// Handler returns the routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/enroll", s.enroll)
	mux.HandleFunc("GET /v1/enroll/{id}", s.poll)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.Recovery != nil && s.Recovery(r.Context()) {
			w.Header().Set("Retry-After", "300")
			writeErr(w, http.StatusServiceUnavailable, "E_RECOVERY", "server in recovery mode, retry later")
			return
		}
		if !s.allow(sourceIP(r)) {
			w.Header().Set("Retry-After", "60")
			writeErr(w, http.StatusTooManyRequests, "E_RATE_LIMITED", "at most 10 enrollment requests per minute from one address")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	var se *enroll.SchemaError
	switch {
	case errors.As(err, &se):
		writeErr(w, http.StatusBadRequest, "E_SCHEMA", se.Error())
	case errors.Is(err, enroll.ErrToken):
		writeErr(w, http.StatusForbidden, proto.ErrEnrollToken, err.Error())
	case errors.Is(err, enroll.ErrRejected):
		writeErr(w, http.StatusGone, proto.ErrEnrollRejected, err.Error())
	case errors.Is(err, enroll.ErrExpired):
		writeErr(w, http.StatusGone, proto.ErrEnrollExpired, err.Error())
	case errors.Is(err, enroll.ErrSecret):
		writeErr(w, http.StatusNotFound, "E_NOT_FOUND", err.Error())
	default:
		if s.Log != nil {
			s.Log.Printf("enroll: %v", err)
		}
		writeErr(w, http.StatusServiceUnavailable, "E_UNAVAILABLE", "try again")
	}
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	b, err := io.ReadAll(io.LimitReader(r.Body, 64<<10+1))
	if err != nil || len(b) > 64<<10 {
		writeErr(w, http.StatusRequestEntityTooLarge, "E_TOO_LARGE", "")
		return
	}
	var req proto.EnrollRequest
	if err := proto.Decode(b, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "E_SCHEMA", err.Error())
		return
	}
	resp, err := s.Svc.Enroll(r.Context(), req, sourceIP(r))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, resp)
}

// poll answers GET /v1/enroll/{id}?wait=N: it waits up to N seconds (at most 55) for the certificate, so an approved
// device makes first contact within about a second of its record's signature (N183).
func (s *Server) poll(w http.ResponseWriter, r *http.Request) {
	id, secret := r.PathValue("id"), r.Header.Get(proto.PollSecretHeader)
	wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
	wait = min(max(wait, 0), MaxWait)
	deadline := time.Now().Add(time.Duration(wait) * time.Second)
	for {
		cert, err := s.Svc.Poll(r.Context(), id, secret)
		if err != nil {
			s.fail(w, err)
			return
		}
		if cert != nil {
			writeJSON(w, http.StatusOK, cert)
			return
		}
		if time.Now().After(deadline) {
			writeJSON(w, http.StatusAccepted, proto.EnrollPending{State: "pending"})
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(time.Second):
		}
	}
}

// Serve listens until ctx ends: TLS 1.3, server certificate only.
func (s *Server) Serve(ctx context.Context, ln net.Listener, certFile, keyFile string) error {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}}
	// Unauthenticated: a request (head and body, at most 64 KiB) must arrive within 30 s, an idle connection is closed.
	srv := &http.Server{Handler: s.Handler(), TLSConfig: cfg, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		IdleTimeout: 120 * time.Second, ErrorLog: s.Log,
		BaseContext: func(net.Listener) context.Context { return ctx }}
	go func() {
		<-ctx.Done()
		sh, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(sh)
	}()
	err = srv.Serve(tls.NewListener(ln, cfg))
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
