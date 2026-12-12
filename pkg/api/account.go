package api

import (
	"net/http"
	"strconv"

	"github.com/UQOne/UMIQO/pkg/core"
)

func decodeAddress(value string) ([]byte, error) {
	account, err := core.ParseAddress(value)
	if err != nil {
		return nil, err
	}
	return account.Binary(), nil
}

func (s *Server) account(w http.ResponseWriter, r *http.Request) {
	address, err := decodeAddress(r.PathValue("address"))
	if err != nil {
		fail(w, 400, err)
		return
	}
	respond(w, 200, map[string]any{
		"enrolled_signer": s.node.Engine.AccountSigner(address), "address": r.PathValue("address"), "nonce": s.node.Engine.Nonce(address),
		"balances": map[string]any{core.NativeAssetUMIQ: map[string]any{
			"public":                 strconv.FormatUint(s.node.Engine.BalanceUMIQ(address), 10),
			"private":                nil,
			"private_balance_source": "CLIENT",
		}},
		"balance_status": "AVAILABLE", "finalized_height": s.node.Store.Height(),
	})
}

func (s *Server) accountAssets(w http.ResponseWriter, r *http.Request) {
	address, err := decodeAddress(r.PathValue("address"))
	if err != nil {
		fail(w, 400, err)
		return
	}
	respond(w, 200, map[string]any{
		"items": []any{map[string]any{
			"asset_id":               core.NativeAssetUMIQ,
			"symbol":                 core.NativeAssetUMIQ,
			"decimals":               9,
			"public_balance":         strconv.FormatUint(s.node.Engine.BalanceUMIQ(address), 10),
			"private_balance":        nil,
			"private_balance_source": "CLIENT",
		}},
		"status":           "AVAILABLE",
		"finalized_height": s.node.Store.Height(),
	})
}

func (s *Server) accountNonce(w http.ResponseWriter, r *http.Request) {
	address, err := decodeAddress(r.PathValue("address"))
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	respond(w, http.StatusOK, map[string]uint64{"nonce": s.node.Engine.Nonce(address)})
}
