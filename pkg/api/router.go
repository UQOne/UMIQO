package api

import (
	"net/http"
	"strings"

	"golang.org/x/sync/semaphore"

	"github.com/UQOne/UMIQO/pkg/p2p"
)

func (s *Server) registerPublic() {
	s.simulations = make(chan struct{}, 2)
	s.batchRequests = make(chan struct{}, 96)
	s.batchBytes = semaphore.NewWeighted(batchByteBudget)
	s.batchCommitBytes = semaphore.NewWeighted(batchByteBudget)
	route := func(pattern string, handler http.HandlerFunc) {
		s.mux.HandleFunc(pattern, handler)
		s.mux.HandleFunc(strings.Replace(pattern, " /api/", " /v1/", 1), handler)
	}
	route("GET /api/contracts", s.contracts)
	route("GET /api/contracts/{contract}/nft/{id}", s.nft543)
	route("POST /api/contracts/call", s.callContract)
	route("POST /api/fees/estimate", s.estimateFee)
	route("GET /api/status", s.status)
	route("POST /api/transactions", s.submit)
	route("POST /api/transactions/batch", s.submitTransferBatch)
	route("GET /api/blocks/{height}", s.block)
	route("GET /api/accounts/{address}/nonce", s.accountNonce)
	route("GET /api/account/{address}", s.account)
	route("GET /api/account/{address}/assets", s.accountAssets)
	route("GET /api/account/{address}/activity", s.accountActivity)
	route("GET /api/transaction/{hash}", s.transaction)
	route("GET /api/transaction/{hash}/status", s.transactionStatus)
	route("GET /api/network/status", s.networkStatus)
	route("GET /api/network/activity", s.networkActivity)
	route("GET /api/privacy/scan", s.privacyScan)
	route("GET /api/privacy/config", s.privacyConfig)
	route("GET /api/staking/config", s.stakingConfig)
	route("GET /api/staking/node/{address}", s.walletNodeStake)
	route("GET /api/staking/structures/{index}", s.stakingStructure)
	route("GET /api/staking/addresses/{address}", s.stakingAddress)
	route("GET /api/staking/tickets/{id}", s.stakingTicket)
	route("GET /api/finality", s.finality)
	route("GET /api/tasks", s.listTasks)
	if s.node != nil && s.node.Key != nil {
		route("POST /api/tasks", s.registerTask)
	}
}

func (s *Server) registerAdmin() {
	s.mux.HandleFunc("GET /admin/network/status", s.networkStatus)
	s.mux.HandleFunc("GET /admin/network/peers", func(w http.ResponseWriter, r *http.Request) {
		if network, ok := s.node.Network.(*p2p.TCP); ok {
			respond(w, 200, map[string]any{"advertised": network.Addr(), "connected": network.Peers(), "known": network.KnownPeerCount()})
			return
		}
		http.NotFound(w, r)
	})
	s.mux.HandleFunc("GET /admin/blocks/{height}", s.block)
	s.mux.HandleFunc("POST /admin/transactions", s.submit)
	s.mux.HandleFunc("POST /admin/transactions/batch", s.submitBatch)
	s.mux.HandleFunc("POST /admin/batches", s.acceptBatchData)
	s.mux.HandleFunc("POST /admin/batch-manifests", s.signBatchManifest)
	s.mux.HandleFunc("POST /admin/certified-bundles", s.acceptCertifiedBundle)
	s.mux.HandleFunc("POST /admin/block/production", s.blockProduction)
	s.mux.HandleFunc("GET /admin/consensus/debug", s.consensusDebug)
	s.mux.HandleFunc("GET /admin/batches/metrics", func(w http.ResponseWriter, r *http.Request) { respond(w, 200, s.node.AdmissionDiagnostics()) })
	s.mux.HandleFunc("POST /admin/block/produce", s.produce)
	s.mux.HandleFunc("GET /admin/metrics/raw", s.metrics)
}
