package api

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/privacy/shielded"
	"github.com/UQOne/UMIQO/pkg/staking"
)

func (s *Server) stakingConfig(w http.ResponseWriter, r *http.Request) {
	p, count, height, ok := s.node.Engine.StakingPolicy()
	response := map[string]any{
		"configured": ok, "creation_enabled": ok && height >= p.ActivationHeight,
		"deposits_enabled": false, "rewards_enabled": false, "structure_count": count,
		"finalized_height": height, "factory": staking.Factory,
		"creation_fee_nano": strconv.FormatUint(staking.CreationFee, 10),
	}
	if ok {
		response["policy"] = p
	}
	u, pin, configured := s.node.Engine.StakingUpgrade()
	l, live := s.node.Engine.StakingExecution()
	active := configured && live && height >= u.ActivationHeight
	response["structure_codes_enabled"] = active && u.VersionAt(height) != shielded.BridgeUpgradeVersionLegacy
	response["personal_addresses_enabled"] = active && l.PersonalAddresses()
	response["fee_address_enabled"] = active && l.PersonalAddresses() && u.VersionAt(height) == shielded.BridgeUpgradeVersion
	response["deposits_enabled"], response["withdrawals_enabled"], response["rewards_enabled"] = active, active, active
	if configured {
		if u.FiveTiersAt(height) {
			response["rate_tiers"] = staking.FiveTiers()
			response["rate_period_seconds"] = staking.MonthSeconds
		}
		response["execution_upgrade"] = u
		response["execution_upgrade_hash"] = pin.String()
	}
	if live {
		response["accrual_time"] = l.Time()
		response["reward_reserved_nano"] = strconv.FormatUint(l.Reserved().FloorNano(), 10)
		response["reward_issued_nano"] = strconv.FormatUint(l.Issued(), 10)
		response["principal_nano"] = strconv.FormatUint(l.Principal(), 10)
		response["withdrawal_escrow_nano"] = strconv.FormatUint(l.Claims(), 10)
		response["active_structure_count"] = l.ActivePools()
		response["rewards_exhausted"] = l.Reserved() == staking.NanoAmount(staking.RewardBudget)
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, http.StatusOK, response)
}

func (s *Server) stakingStructure(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("index")
	var record staking.Structure
	var ok bool
	if staking.ValidStructureCode(key) {
		record, ok = s.node.Engine.StakingStructureByCode(key)
	} else {
		index, err := strconv.ParseUint(key, 10, 64)
		if err != nil || index == 0 || index > staking.MaxStructures || strconv.FormatUint(index, 10) != key {
			fail(w, http.StatusBadRequest, errors.New("invalid staking structure index or code"))
			return
		}
		record, ok = s.node.Engine.StakingStructure(index)
	}
	if !ok {
		fail(w, http.StatusNotFound, errors.New("staking structure not found"))
		return
	}
	owner, err := record.Owner.Address()
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	response := map[string]any{
		"index": record.Index, "id": record.ID.String(), "chain_context": record.Chain.String(),
		"owner": owner, "creator_nonce": strconv.FormatUint(record.CreatorNonce, 10), "created_height": record.CreatedHeight,
		"deposits_enabled": false, "rewards_enabled": false,
	}
	if record.Code != "" {
		response["code"] = record.Code
	}
	u, _, configured := s.node.Engine.StakingUpgrade()
	l, live := s.node.Engine.StakingExecution()
	if live && l.PersonalAddresses() {
		response["fee_address"], _ = record.DepositFeeRecipient().Address()
	} else if p, _, _, found := s.node.Engine.StakingPolicy(); found {
		response["fee_address"] = p.FeeRecipient
	}
	active := configured && live && l.Time() > 0
	response["deposits_enabled"], response["withdrawals_enabled"], response["rewards_enabled"] = active, active, active
	response["stake_nano"], response["principal_nano"], response["shares"] = "0", "0", "0"
	response["balance_q128"] = staking.NanoAmount(0).String()
	rate := staking.HistoricalRateBPS
	if configured && u.FiveTierHeight != 0 {
		_, _, height, _ := s.node.Engine.StakingPolicy()
		if u.FiveTiersAt(height) {
			rate = staking.MonthlyRateBPS
		}
	}
	response["monthly_rate_bps"] = rate(0)
	if p, found := l.Pool(record.Index); live && found {
		response["stake_nano"] = strconv.FormatUint(p.Balance.FloorNano(), 10)
		response["principal_nano"] = strconv.FormatUint(p.Principal, 10)
		response["shares"] = p.Shares.String()
		response["balance_q128"] = p.Balance.String()
		response["monthly_rate_bps"] = rate(p.Balance.FloorNano())
	}
	if configured {
		response["activation_height"] = u.ActivationHeight
	}
	if live {
		response["accrual_time"] = l.Time()
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, http.StatusOK, response)
}

func (s *Server) stakingTicket(w http.ResponseWriter, r *http.Request) {
	id, e := core.ParseHash(r.PathValue("id"))
	if e != nil || id == (core.Hash{}) || id.String() != r.PathValue("id") {
		fail(w, 400, errors.New("invalid staking ticket ID"))
		return
	}
	l, ok := s.node.Engine.StakingExecution()
	if !ok {
		fail(w, 404, errors.New("staking execution inactive"))
		return
	}
	ticket, ok := l.TicketByID(id)
	if !ok {
		fail(w, 404, errors.New("staking ticket not found"))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, map[string]any{"ticket": map[string]any{"index": ticket.Index, "id": ticket.ID.String(), "structure": ticket.Structure, "kind": ticket.Kind, "shares": ticket.Shares.String(), "amount": strconv.FormatUint(ticket.Amount, 10)}, "claimed": l.TicketClaimed(ticket.Index), "chain_context": s.node.ChainContext.String()})
}

func (s *Server) stakingAddress(w http.ResponseWriter, r *http.Request) {
	a, err := core.ParseStakeAddress(r.PathValue("address"))
	if err != nil {
		fail(w, 400, err)
		return
	}
	l, ok := s.node.Engine.StakingExecution()
	if !ok || !l.PersonalAddresses() {
		fail(w, 404, errors.New("personal staking addresses inactive"))
		return
	}
	record, ok := s.node.Engine.StakingStructure(uint64(a.Index))
	if !ok || record.Code != a.Code {
		fail(w, 404, errors.New("staking structure prefix mismatch"))
		return
	}
	owner, _ := a.Owner.Address()
	feeAddress, _ := record.DepositFeeRecipient().Address()
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, map[string]any{"address": r.PathValue("address"), "structure": a.Index, "owner": owner, "fee_address": feeAddress, "chain_context": l.Context().String(), "stake_nano": strconv.FormatUint(l.AddressBalance(uint64(a.Index), a.Owner), 10)})
}
