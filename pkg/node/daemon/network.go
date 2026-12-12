package daemon

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"time"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/node/pair"
	"github.com/UQOne/UMIQO/pkg/p2p"
	"github.com/UQOne/UMIQO/pkg/privacy/shielded"
)

func (d *service) runNetwork(ctx context.Context, cancel context.CancelFunc) error {
	seedList := []string{}
	for _, seed := range strings.Split(d.cfg.Seeds, ",") {
		if strings.TrimSpace(seed) != "" {
			seedList = append(seedList, strings.TrimSpace(seed))
		}
	}
	var upgradeHash core.Hash
	if d.privacy != nil {
		upgradeHash = d.privacy.upgrade.Hash()
		if d.privacy.staking != nil {
			upgradeHash = shielded.CombinedUpgradeHash(upgradeHash, d.privacy.staking.upgrade.Hash())
		}
	}
	committeeEngine := d.node.Engine
	committeeIDs := func() []string {
		ep, ok := committeeEngine.ValidatorSet(committeeEngine.EpochState().CurrentEpoch)
		if !ok {
			return nil
		}
		ids := make([]string, 0, len(ep.Validators))
		for _, v := range ep.Validators {
			ids = append(ids, hex.EncodeToString(v.ConsensusKey))
		}
		return ids
	}

	var err error
	if d.cfg.PairReady != "" {
		c := d.genesis.Consensus
		if c == nil || !c.HybridSignatures || len(c.Validators) != 2 || c.Staking != nil {
			return errors.New("warm followers require a pinned isolated pair")
		}
		d.key, err = waitPairRole(
			ctx,
			d.node,
			p2p.TCPConfig{
				NetworkID:     d.genesis.NetworkID,
				GenesisHash:   d.genesis.GenesisHash,
				UpgradeHash:   upgradeHash,
				IdentityKey:   d.key,
				ListenAddr:    d.cfg.P2PAddr,
				Seeds:         seedList,
				MaxPeers:      d.cfg.MaxPeers,
				RequireHybrid: true,
				CommitteeIDs:  committeeIDs,
			},
			d.cfg.PublicAddr,
		)
		if err != nil {
			return err
		}
		id := hex.EncodeToString(signing.Public(d.key))
		slot := -1
		for i, v := range c.Validators {
			if hex.EncodeToString(v.ConsensusKey) == id {
				slot = i
			}
		}
		if slot < 0 {
			return errors.New("unknown pair signer")
		}
		dir := filepath.Join(d.cfg.PairReady, fmt.Sprintf("slot-%d", slot))
		fence, e := pair.OpenFence(dir, d.genesis.GenesisHash+"/"+id)
		if e != nil {
			return e
		}
		defer fence.Close()
		votes, e := consensus.OpenVoteGuard(filepath.Join(dir, "votes.json"))
		if e != nil {
			return e
		}
		props, e := consensus.OpenProposalStore(filepath.Join(dir, "proposals.json"))
		if e != nil {
			return e
		}
		release := consensus.KeepJournalWritersOpen(votes, props)
		defer release()
		wait, done := context.WithTimeout(ctx, 3*time.Second)
		d.node, err = d.node.PromotePairFollower(wait, d.key, votes, props, fence.BeforePrune)
		done()
		if err != nil {
			return err
		}
		if err = fence.Check(d.db.Block); err != nil {
			return err
		}
		d.node.SetEmptyBlockInterval(d.cfg.EmptyBlockInterval)
		d.cfg.FullNode = false
		d.supervised = true
		d.height = d.db.Height()
		log.Printf("promoted warm follower at height %d", d.height)
	}
	requireHybrid := d.cfg.FullNode || d.genesis.Consensus != nil && d.genesis.Consensus.HybridSignatures
	handlers := p2p.TCPHandlers{
		OnTransaction:     d.node.AcceptTransaction,
		Height:            d.node.Store.Height,
		OnFinalizedFrom:   d.node.EnqueueFinalizedFrom,
		OnFinalizedRange:  d.node.EnqueueFinalizedRange,
		OnFinalizedTarget: d.node.ObserveFinalizedCatchupTarget,
		FinalizedFrom:     d.node.FinalizedFrom,
	}
	if !d.cfg.FullNode {
		handlers.OnBlock, handlers.BlocksFrom = d.node.AcceptBlock, d.node.BlocksFrom
		handlers.OnProposal, handlers.OnVote, handlers.OnCollectorVote = d.node.EnqueueProposal, d.node.EnqueueVote, d.node.EnqueueCollectorVote
		handlers.OnCertificateTimed, handlers.OnEvidence = d.node.EnqueueCertificateTimed, d.node.EnqueueEvidence
	}
	tcpConfig := p2p.TCPConfig{
		NodeID:        hex.EncodeToString(signing.Public(d.key)),
		NetworkID:     d.genesis.NetworkID,
		GenesisHash:   d.genesis.GenesisHash,
		UpgradeHash:   upgradeHash,
		IdentityKey:   d.key,
		ListenAddr:    d.cfg.P2PAddr,
		Seeds:         seedList,
		AdvertiseAddr: d.cfg.P2PAdvertise,
		PeerBookPath:  filepath.Join(d.cfg.DataDir, "peers.json"),
		MaxPeers:      d.cfg.MaxPeers,
		AllowLAN:      d.cfg.AllowLAN,
		RequireHybrid: requireHybrid,
		SyncFollower:  d.cfg.FullNode,
		CommitteeIDs:  committeeIDs,
	}
	configureNodeGate(&tcpConfig, d.genesis, d.node.Engine, cancel)
	transport, err := p2p.NewTCP(tcpConfig, handlers)
	if err != nil {
		return err
	}
	d.node.SetNetwork(transport)
	if err = d.node.StartConsensusReactor(ctx); err != nil {
		return err
	}
	if err = transport.Start(ctx); err != nil {
		cancel()
		return err
	}
	defer transport.Close()
	defer cancel()

	if d.cfg.PairRelay {
		go d.node.RelayPairBacklog(ctx)
	}
	if d.cfg.ConsensusStartPeers > 0 {
		deadline := time.Now().Add(d.cfg.ConsensusStartTimeout)
		for transport.ValidatorPeerCount() < d.cfg.ConsensusStartPeers && time.Now().Before(deadline) {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(25 * time.Millisecond):
			}
		}
		if transport.ValidatorPeerCount() < d.cfg.ConsensusStartPeers {
			return fmt.Errorf("consensus peer-ready barrier timed out: authenticated=%d required=%d", transport.ValidatorPeerCount(), d.cfg.ConsensusStartPeers)
		}
		log.Printf(
			"consensus peer-ready barrier passed: authenticated=%d network=%s genesis=%s",
			transport.ValidatorPeerCount(),
			d.genesis.NetworkID,
			d.genesis.GenesisHash,
		)
	}
	if d.supervised {
		go d.node.RecoverPairConnections(ctx, d.cfg.MaxBlockTxs)
	}
	if d.supervised && d.height > 0 {
		d.node.MarkConsensusSynced()
	}
	if d.cfg.Managed && d.height > 0 {
		go d.node.WaitForCertifiedRejoin(ctx, d.height, len(d.genesis.Consensus.Validators)-1)
	}

	return d.serve(ctx, cancel, transport, tcpConfig.AuthorizeNode != nil)
}
