package api

import (
	"bytes"
	"net/http"
	"strconv"

	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/p2p"
)

func (s *Server) networkStatus(w http.ResponseWriter, _ *http.Request) {
	entry, ok := s.node.LastFinalized()
	height := uint64(0)
	hash := ""
	root := ""
	if ok {
		height = entry.Block.Header.Height
		hash = entry.Block.Hash().String()
		root = entry.Block.Header.StateRoot.String()
	}
	status := map[string]any{
		"epoch":                      s.node.Engine.EpochState(),
		"network":                    s.node.NetworkID,
		"chain_context":              s.node.ChainContext.String(),
		"max_tx_ttl_blocks":          s.node.MaxTxTTLBlocks,
		"hybrid_signatures_required": s.node.Engine.HybridRequired(),
		"transaction_formats":        s.node.Engine.TransactionFormats(),
		"logix_activation_height":    s.node.Engine.LogixHeight(),
		"status":                     "HEALTHY",
		"protocol_version":           p2p.ProtocolVersion,
		"finalized_height":           height,
		"finalized_hash":             hash,
		"state_root":                 root,
		"peers":                      s.node.PeerCount(),
	}
	status["node_role"] = "full"
	status["syncing"] = s.node.IsCatchingUp()
	if network, ok := s.node.Network.(*p2p.TCP); ok {
		status["known_peers"] = network.KnownPeerCount()
		status["node_authorized"] = network.NodeAuthorized()
		if !network.NodeAuthorized() {
			status["status"] = "WAITING_FOR_NODE_ACCESS"
		}
	}
	if ep, ok := s.node.Engine.ValidatorSet(s.node.Engine.EpochState().CurrentEpoch); ok && len(ep.Validators) > 0 {
		status["validator_peers"] = s.node.ValidatorPeerCount()
		if s.node.Key != nil {
			id := signing.Public(s.node.Key)
			for _, v := range ep.Validators {
				if bytes.Equal(v.ConsensusKey, id) {
					status["node_role"] = "validator"
					break
				}
			}
		}
		upgraded := true
		for _, v := range ep.Validators {
			if !signing.UsesSHA3(v.ConsensusKey) {
				upgraded = false
				break
			}
		}
		if upgraded {
			status["consensus_hash"] = "SHA3-256"
			status["validator_signatures"] = "Ed25519+ML-DSA-65"
			status["wallet_signature_suite"] = "UQH2"
		}
	}
	if total, matched := s.node.Engine.FinalizedSupply(height); matched {
		status["total_supply_nano"] = strconv.FormatUint(total, 10)
	}
	respond(w, 200, status)
}

func (s *Server) finality(w http.ResponseWriter, _ *http.Request) {
	entry, ok := s.node.LastFinalized()
	if !ok {
		respond(w, http.StatusOK, map[string]any{"finalized_height": 0})
		return
	}
	respond(w, http.StatusOK, map[string]any{
		"finalized_height": entry.Block.Header.Height,
		"block_hash":       entry.Block.Hash(),
		"state_root":       entry.Block.Header.StateRoot,
		"certificate":      entry.Certificate,
	})
}
