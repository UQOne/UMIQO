package node

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/p2p"
	"github.com/UQOne/UMIQO/pkg/storage"
	"github.com/UQOne/UMIQO/pkg/storage/finalitylog"
)

func (n *Node) ConfigureConsensus(
	networkID string,
	epochLength uint64,
	log *finalitylog.Log,
	guard *consensus.VoteGuard,
	proposalStore *consensus.ProposalStore,
	evidenceStore *consensus.EvidenceStore,
) error {
	if networkID == "" || epochLength == 0 || log == nil || guard == nil || proposalStore == nil || evidenceStore == nil {
		return errors.New("complete consensus configuration is required")
	}
	if !core.ValidChainContext(n.ChainContext) {
		return errors.New("explicit chain context is required for consensus/v2")
	}
	if e := n.validateJournals(guard, proposalStore); e != nil {
		return e
	}
	records := []consensus.ValidatorRecord{}
	for _, v := range n.Consensus.Validators() {
		records = append(records, consensus.ValidatorRecord{ID: v.ID, Stake: v.Stake, ServiceScore: 10_000, Active: true})
	}
	epochState, err := consensus.NewEpochStore(epochLength, records)
	if err != nil {
		return err
	}
	if _, exists := n.Engine.ValidatorSet(0); !exists && n.Store.Height() == 0 {
		validators := make([]core.ProtocolValidator, 0, len(records))
		for _, record := range records {
			validators = append(validators, core.ProtocolValidator{ValidatorID: fmt.Sprintf("%x", record.ID), ConsensusKey: record.ID, VotingWeight: record.Stake})
		}
		if err = n.Engine.InitializeEpoch(epochLength, validators); err != nil {
			return err
		}
	}
	if len(records) > 0 {
		n.Engine.ConfigureProtocol(networkID, records[0].ID)
	}
	if n.Store.Height() > log.Height() {
		return errors.New("canonical block log is ahead of finalized log")
	}
	if log.Height() > n.Store.Height() {
		n.catchupRestartTotal.Add(1)
	}
	for height := uint64(1); height <= log.Height(); height++ {
		var entry finalitylog.Entry
		var recovered finalitylog.RecoveredTransfers
		var verifiedBody bool
		if file, ok := n.Store.(*storage.File); ok {
			recovered, verifiedBody = file.RecoveredTransfers(height, log)
		}
		if verifiedBody {
			entry.Block.Header, entry.Certificate = recovered.Header, recovered.Certificate
		} else {
			entry, err = log.Entry(height)
			if err != nil {
				return err
			}
		}
		if entry.Certificate.NetworkID != networkID ||
			entry.Certificate.ChainContext != n.ChainContext ||
			entry.Certificate.Height != height ||
			entry.Block.Header.Height != height ||
			entry.Certificate.BlockHash != entry.Block.Hash() ||
			entry.Certificate.Phase != consensus.MessagePrecommit ||
			entry.Certificate.Epoch != (height-1)/epochLength {
			return errors.New("finalized entry network mismatch")
		}
		committee, committeeErr := epochState.CommitteeForHeight(height)
		if record, ok := n.Engine.ValidatorSet((height - 1) / epochLength); ok {
			if record.HybridGovernance != nil {
				if !verifiedBody {
					if err := entry.Block.Verify(); err != nil {
						return err
					}
				}
				member := false
				for _, v := range record.Validators {
					if bytes.Equal(v.ConsensusKey, entry.Block.Header.Proposer) {
						member = true
						break
					}
				}
				if !member || entry.Block.Header.ValidatorSetHash != record.ValidatorSetHash || entry.Block.Header.Epoch != record.Epoch {
					return errors.New("invalid hybrid finalized proposer or epoch")
				}
			}
			committee = nil
			committeeErr = nil
			for _, v := range record.Validators {
				committee = append(committee, consensus.ValidatorRecord{ID: v.ConsensusKey, Stake: v.VotingWeight, ServiceScore: 10_000, Active: true})
			}
		}
		if committeeErr != nil {
			return committeeErr
		}
		if err = entry.Certificate.Verify(committee); err != nil {
			return fmt.Errorf("finalized entry %d: %w", height, err)
		}
		if err = epochState.ApplyFinalized(height); err != nil {
			return fmt.Errorf("recover epoch boundary %d: %w", height, err)
		}
		if height <= n.Store.Height() {
			if !verifiedBody {
				existing, err := n.Store.Block(height)
				if err != nil || existing.Hash() != entry.Block.Hash() {
					return errors.New("FINALIZED state conflict during recovery")
				}
			}
			n.alreadyAppliedRecordTotal.Add(1)
			continue
		}
		if err = n.Engine.Import(entry.Block); err != nil {
			return fmt.Errorf("recover finalized block %d: %w", height, err)
		}
		n.catchupReplayTotal.Add(1)
	}
	return n.restoreConsensus(networkID, epochLength, log, guard, proposalStore, evidenceStore, records, epochState)
}

func (n *Node) validateJournals(guard *consensus.VoteGuard, proposalStore *consensus.ProposalStore) error {
	for _, message := range guard.Messages() {
		if message.ConsensusVersion != 2 || message.ChainContext != n.ChainContext {
			return errors.New("incompatible consensus WAL; consensus-wal/v2 required")
		}
	}
	for _, proposal := range proposalStore.All() {
		if proposal.Message.ConsensusVersion != 2 || proposal.Message.ChainContext != n.ChainContext {
			return errors.New("incompatible proposal WAL; consensus-wal/v2 required")
		}
	}
	return nil
}

func (n *Node) restoreConsensus(
	networkID string,
	epochLength uint64,
	log *finalitylog.Log,
	guard *consensus.VoteGuard,
	proposalStore *consensus.ProposalStore,
	evidenceStore *consensus.EvidenceStore,
	records []consensus.ValidatorRecord,
	epochState *consensus.EpochStore,
) error {
	n.mu.Lock()
	n.NetworkID = networkID
	n.EpochLength = epochLength
	n.Finality = log
	n.VoteGuard = guard
	n.ProposalStore = proposalStore
	n.EvidenceStore = evidenceStore
	n.committee = records
	n.epochState = epochState
	grace := 3*time.Second + time.Duration(len(records))*350*time.Millisecond
	if grace > 10*time.Second {
		grace = 10 * time.Second
	}
	n.consensusReadyAt = time.Now().Add(grace)
	n.roundStartedAt = time.Now().UTC()
	n.consensusStep = "PROPOSE"
	n.pacemakerGeneration++
	nextHeight := n.Store.Height() + 1
	for _, proposal := range proposalStore.All() {
		if proposal.Block.Header.Height > n.Store.Height() {
			n.candidates[proposal.Block.Hash()] = proposal.Block
			n.proposalRounds[proposal.Block.Hash()] = proposal.Message.Round
			if proposal.Message.Height == nextHeight && proposal.Message.Round >= n.round {
				n.round = proposal.Message.Round + 1
			}
		}
	}
	if certificate, ok := proposalStore.QC(nextHeight); ok {
		if err := certificate.Verify(n.committeeForRecovery(nextHeight, epochLength, records)); err != nil {
			n.mu.Unlock()
			return fmt.Errorf("recover durable valid QC: %w", err)
		}
		if _, candidateKnown := n.candidates[certificate.BlockHash]; candidateKnown {
			n.validQC[nextHeight] = certificate
			if certificate.Round >= n.round {
				n.round = certificate.Round + 1
			}
		}
	}
	for _, message := range guard.Messages() {
		if message.NetworkID == networkID && message.Height == nextHeight && message.Epoch == n.epoch(nextHeight) && message.Round >= n.round {
			n.round = message.Round + 1
		}
	}
	for _, item := range evidenceStore.All() {
		id, _ := consensus.EvidenceID(item)
		n.evidence[id] = item
	}
	n.mu.Unlock()
	return nil
}

func (n *Node) committeeForRecovery(height, length uint64, fallback []consensus.ValidatorRecord) []consensus.ValidatorRecord {
	if record, ok := n.Engine.ValidatorSet((height - 1) / length); ok {
		out := make([]consensus.ValidatorRecord, 0, len(record.Validators))
		for _, v := range record.Validators {
			out = append(out, consensus.ValidatorRecord{ID: v.ConsensusKey, Stake: v.VotingWeight, ServiceScore: 10_000, Active: true})
		}
		return out
	}
	return fallback
}

func (n *Node) epoch(height uint64) uint64 { return (height - 1) / n.EpochLength }
func (n *Node) committeeForHeight(height uint64) ([]consensus.ValidatorRecord, error) {
	if n.Engine != nil && n.EpochLength > 0 {
		if record, ok := n.Engine.ValidatorSet((height - 1) / n.EpochLength); ok {
			out := make([]consensus.ValidatorRecord, 0, len(record.Validators))
			for _, validator := range record.Validators {
				out = append(out, consensus.ValidatorRecord{ID: validator.ConsensusKey, Stake: validator.VotingWeight, ServiceScore: 10_000, Active: true})
			}
			return out, nil
		}
	}
	store := n.epochState
	fallback := append([]consensus.ValidatorRecord(nil), n.committee...)
	if store == nil {
		return fallback, nil
	}
	return store.CommitteeForHeight(height)
}

func proposerForCommittee(committee []consensus.ValidatorRecord, height uint64, round uint32, previous core.Hash) (consensus.Validator, error) {
	validators := make([]consensus.Validator, 0, len(committee))
	for _, record := range committee {
		validators = append(validators, consensus.Validator{ID: record.ID, Stake: record.Stake})
	}
	apos, err := consensus.New(validators)
	if err != nil {
		return consensus.Validator{}, err
	}
	return apos.ProposerForRound(height, round, previous), nil
}

func (n *Node) MarkConsensusSynced() { n.mu.Lock(); n.consensusReadyAt = time.Time{}; n.mu.Unlock() }
func (n *Node) ConsensusDebug() (uint32, []consensus.Message) {
	n.mu.Lock()
	round := n.round
	n.mu.Unlock()
	return round, n.VoteGuard.Messages()
}

func (n *Node) observeRound(round uint32, phase string, height uint64, hash core.Hash) {
	n.mu.Lock()
	changed := false
	if n.catchupMode == "LIVE" && height == n.Store.Height()+1 && n.finalizingHeight == 0 && round >= n.round {
		n.round = round + 1
		n.roundStartedAt = n.Clock().UTC()
		n.activeRoundHeight = height
		n.activeRound = round
		n.consensusStep = phase
		n.pacemakerGeneration++
		changed = true
	}
	n.mu.Unlock()
	if changed {
		n.recordRoundChange(phase)
	}
	n.recordConsensusEvent(height, round, hash, phase)
}

func (n *Node) consensusNetwork() (p2p.ConsensusNetwork, error) {
	network, ok := n.Network.(p2p.ConsensusNetwork)
	if !ok {
		return nil, errors.New("network does not support APoS messages")
	}
	return network, nil
}

func (n *Node) HandleEvidence(ctx context.Context, evidence consensus.EquivocationEvidence) error {
	if evidence.First.ConsensusVersion != 2 || evidence.First.ChainContext != n.ChainContext || evidence.Second.ChainContext != n.ChainContext {
		return errors.New("evidence consensus context mismatch")
	}
	if err := evidence.Verify(); err != nil {
		return err
	}
	id, _ := consensus.EvidenceID(evidence)
	n.mu.Lock()
	if _, ok := n.evidence[id]; ok {
		n.mu.Unlock()
		return nil
	}
	n.evidence[id] = evidence
	n.mu.Unlock()
	if err := n.EvidenceStore.Put(evidence); err != nil {
		return err
	}
	if network, err := n.consensusNetwork(); err == nil {
		_ = network.BroadcastEvidence(ctx, evidence)
	}
	return nil
}
