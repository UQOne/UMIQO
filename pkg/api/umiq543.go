package api

import (
	"errors"
	"net/http"
	"regexp"
	"strconv"

	"github.com/UQOne/UMIQO/pkg/logix/apps"
)

var logixInstanceID = regexp.MustCompile(`^L[A-Z2-7]{52}$`)

func (s *Server) nft543(w http.ResponseWriter, r *http.Request) {
	contract, token := r.PathValue("contract"), r.PathValue("id")
	id, err := strconv.ParseInt(token, 10, 64)
	if !logixInstanceID.MatchString(contract) || err != nil || id < 0 || strconv.FormatInt(id, 10) != token {
		fail(w, 400, errors.New("expected a Logix contract ID and a canonical nonnegative int64 token ID"))
		return
	}
	if !s.enterSimulation(w) {
		return
	}
	defer func() { <-s.simulations }()
	data, err := s.node.Engine.NFT543(r.Context(), contract, id)
	if errors.Is(err, apps.ErrNotUMIQ543) {
		fail(w, 404, err)
		return
	}
	if err != nil {
		simulationError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, data)
}
