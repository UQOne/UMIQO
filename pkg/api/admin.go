package api

import (
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/pprof"
	"net/netip"
	"strings"

	"github.com/UQOne/UMIQO/pkg/node"
	"github.com/UQOne/UMIQO/pkg/node/autonomous"
)

func NewAdminHandler(n *node.Node, profiling bool, token [32]byte, rollout http.HandlerFunc) (http.Handler, error) {
	if token == [32]byte{} {
		return nil, errors.New("admin token is required")
	}
	s := &Server{node: n, mux: http.NewServeMux()}
	s.registerAdmin()
	if profiling {
		s.registerProfiling()
	}
	if rollout != nil {
		s.mux.HandleFunc("GET /admin/rollout", rollout)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		client, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil || !client.Addr().Unmap().IsLoopback() {
			http.Error(w, "local access only", http.StatusForbidden)
			return
		}
		values := r.Header.Values("Authorization")
		var supplied [32]byte
		if len(values) == 1 {
			scheme, credential, ok := strings.Cut(values[0], " ")
			if ok && strings.EqualFold(scheme, "Bearer") && len(credential) == 64 {
				if _, err := hex.Decode(supplied[:], []byte(credential)); err == nil && subtle.ConstantTimeCompare(supplied[:], token[:]) == 1 {
					r.Header.Del("Authorization")
					s.mux.ServeHTTP(w, r)
					return
				}
			}
		}
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "authentication required", http.StatusUnauthorized)
	}), nil
}

func (s *Server) registerProfiling() {
	s.mux.HandleFunc("GET /debug/pprof/", pprof.Index)
	s.mux.HandleFunc("GET /debug/pprof/cmdline", pprof.Cmdline)
	s.mux.HandleFunc("GET /debug/pprof/profile", pprof.Profile)
	s.mux.HandleFunc("GET /debug/pprof/symbol", pprof.Symbol)
	s.mux.HandleFunc("POST /debug/pprof/symbol", pprof.Symbol)
	s.mux.HandleFunc("GET /debug/pprof/trace", pprof.Trace)
}

func (s *Server) blockProduction(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Paused bool   `json:"paused"`
		Blocks uint64 `json:"blocks,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&input); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if !input.Paused && input.Blocks > 0 {
		s.node.AllowProductionBlocks(input.Blocks)
	} else {
		s.node.SetProductionPaused(input.Paused)
	}
	respond(w, http.StatusOK, map[string]bool{"paused": s.node.ProductionPaused()})
}

func (s *Server) consensusDebug(w http.ResponseWriter, _ *http.Request) {
	respond(w, http.StatusOK, s.node.ConsensusSnapshot())
}

func (s *Server) listTasks(w http.ResponseWriter, _ *http.Request) {
	if s.tasks == nil {
		fail(w, http.StatusServiceUnavailable, errors.New("autonomous scheduler is disabled"))
		return
	}
	respond(w, http.StatusOK, s.tasks.All())
}

func (s *Server) registerTask(w http.ResponseWriter, r *http.Request) {
	if s.tasks == nil {
		fail(w, http.StatusServiceUnavailable, errors.New("autonomous scheduler is disabled"))
		return
	}
	var task autonomous.Task
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&task); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if err := s.tasks.Register(task); err != nil {
		fail(w, http.StatusUnprocessableEntity, err)
		return
	}
	respond(w, http.StatusCreated, task)
}

func (s *Server) produce(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Max int `json:"max"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	if in.Max <= 0 {
		in.Max = 100
	}
	b, err := s.node.Produce(r.Context(), in.Max)
	if err != nil {
		fail(w, 422, err)
		return
	}
	respond(w, 201, b)
}
