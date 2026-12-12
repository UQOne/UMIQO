package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/UQOne/UMIQO/pkg/node"
	"github.com/UQOne/UMIQO/pkg/node/autonomous"
)

type Server struct {
	simulations      chan struct{}
	transferWindow   int
	transferWaiters  chan struct{}
	batchRequests    chan struct{}
	batchBytes       *semaphore.Weighted
	batchCommitBytes *semaphore.Weighted
	node             *node.Node
	tasks            *autonomous.Registry
	mux              *http.ServeMux
	allowedOrigins   map[string]struct{}
	public           bool
	rateMu           sync.Mutex
	rates            map[string]rateEntry
	activityStats    transactionWindowIndex
	privacyScans     privacyScanCache
}

type rateEntry struct {
	Window time.Time
	Count  int
}

func New(n *node.Node) *Server {
	return NewWithTasks(n, nil)
}

func NewWithTasks(n *node.Node, tasks *autonomous.Registry) *Server {
	return NewPublicWithTasks(n, tasks)
}

func NewPublicWithTasks(n *node.Node, tasks *autonomous.Registry) *Server {
	s := &Server{node: n, tasks: tasks, mux: http.NewServeMux(), public: true, rates: map[string]rateEntry{}}
	if n != nil && n.Engine != nil && n.Pool != nil {
		s.transferWindow = hybridTransferWindow(n.Engine.Limits())
		s.transferWaiters = make(chan struct{}, 256)
	}
	s.registerPublic()
	return s
}

func (s *Server) SetAllowedOrigins(origins []string) {
	s.allowedOrigins = map[string]struct{}{}
	for _, origin := range origins {
		if value := strings.TrimSpace(origin); value != "" {
			s.allowedOrigins[value] = struct{}{}
		}
	}
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.public && r.Method != http.MethodOptions && !s.allowRequest(r) {
			w.Header().Set("Retry-After", "60")
			fail(w, http.StatusTooManyRequests, errors.New("public RPC rate limit exceeded"))
			return
		}
		origin := r.Header.Get("Origin")
		if _, allowed := s.allowedOrigins[origin]; origin != "" && allowed {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		}
		if r.Method == http.MethodOptions {
			if origin != "" {
				if _, allowed := s.allowedOrigins[origin]; !allowed {
					fail(w, http.StatusForbidden, errors.New("origin is not allowed"))
					return
				}
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		s.mux.ServeHTTP(w, r)
	})
}

func (s *Server) allowRequest(r *http.Request) bool {
	path := strings.Replace(r.URL.Path, "/api/", "/v1/", 1)
	if r.Method == http.MethodPost && (path == "/v1/transactions" || path == "/v1/transactions/batch") {
		return true
	}
	class, limit := "read", 600
	if r.Method != http.MethodGet {
		class, limit = "write", 60
	}
	host := r.RemoteAddr
	if index := strings.LastIndex(host, ":"); index > 0 {
		host = host[:index]
	}
	key := host + "|" + class
	now := time.Now().UTC()
	s.rateMu.Lock()
	defer s.rateMu.Unlock()
	entry := s.rates[key]
	if entry.Window.IsZero() || now.Sub(entry.Window) >= time.Minute {
		entry = rateEntry{Window: now}
	}
	entry.Count++
	s.rates[key] = entry
	if len(s.rates) > 10_000 {
		for candidate, value := range s.rates {
			if now.Sub(value.Window) >= time.Minute {
				delete(s.rates, candidate)
			}
		}
	}
	return entry.Count <= limit
}

func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, status int, err error) {
	respond(w, status, map[string]string{"error": err.Error()})
}

func (s *Server) status(w http.ResponseWriter, _ *http.Request) {
	respond(w, http.StatusOK, map[string]any{
		"network": s.node.NetworkID,
		"height":  s.node.Store.Height(),
		"mempool": s.node.Pool.Len(),
		"peers":   s.node.PeerCount(),
	})
}
