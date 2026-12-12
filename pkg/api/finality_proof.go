package api

import "net/http"

func (s *Server) EnableFinalityAPI(height uint64) {
	if height == 0 {
		return
	}
	handler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		entry, ok := s.node.LastFinalized()
		if !ok || entry.Block.Header.Height < height {
			http.NotFound(w, r)
			return
		}
		respond(w, http.StatusOK, entry.Certificate)
	}
	s.mux.HandleFunc("GET /v1/network/finality", handler)
	s.mux.HandleFunc("GET /api/network/finality", handler)
}
