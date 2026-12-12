package api

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/staking"
)

func (s *Server) walletNodeStake(w http.ResponseWriter, r *http.Request) {
	wallet := r.PathValue("address")
	owner, err := core.ParseAddress(wallet)
	if err != nil || owner.Kind != core.AccountUser {
		fail(w, 400, errors.New("wallet address required"))
		return
	}
	amount, live := s.node.Engine.WalletNodeStake(owner)
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, map[string]any{
		"address": wallet, "personal_addresses_active": live,
		"minimum_nano": strconv.FormatUint(staking.NodeMinimum, 10),
		"active_nano":  strconv.FormatUint(amount, 10), "eligible": live && amount >= staking.NodeMinimum,
	})
}
