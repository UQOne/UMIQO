package api

import (
	"net/http"
	"strconv"

	"github.com/UQOne/UMIQO/pkg/storage"
)

func (s *Server) block(w http.ResponseWriter, r *http.Request) {
	height, err := strconv.ParseUint(r.PathValue("height"), 10, 64)
	if err != nil {
		fail(w, 400, err)
		return
	}
	b, err := s.node.Store.Block(height)
	if err != nil {
		status := 500
		if err == storage.ErrNotFound {
			status = 404
		}
		fail(w, status, err)
		return
	}
	respond(w, 200, b)
}
