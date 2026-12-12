package daemon

import (
	"context"
	"log"
	"path/filepath"

	"github.com/UQOne/UMIQO/pkg/block"
	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/core/workpool"
	"github.com/UQOne/UMIQO/pkg/storage"
	"github.com/UQOne/UMIQO/pkg/storage/batchstore"
	"github.com/UQOne/UMIQO/pkg/storage/finalitylog"
	"github.com/UQOne/UMIQO/pkg/storage/txindex"
)

func (d *service) restoreNode(validationPool *workpool.Pool) error {
	var err error
	consensusKey := d.key
	if d.cfg.FullNode {
		consensusKey = nil
	}
	d.node, err = newNode(
		consensusKey,
		d.cfg.ContractPath,
		d.cfg.ValidatorsPath,
		d.cfg.GenesisPath,
		d.db,
		block.Limits{MaxBytes: d.cfg.MaxBlockBytes, MaxExecutionUnits: d.cfg.MaxBlockEU},
		d.cfg.MempoolLimit,
		d.privacy,
		d.cfg.LogixHeight,
		d.stateRules,
	)
	if err != nil {
		return err
	}
	d.node.AdmissionWorkers = validationPool
	if d.cfg.FullNode {
		d.node.SetProductionPaused(true)
	}
	log.Printf("recovery: execution state restored at height %d", d.db.Height())
	d.node.SetEmptyBlockInterval(d.cfg.EmptyBlockInterval)
	d.node.BatchGroupCommit = d.cfg.BodyGroupCommit
	d.node.AdmissionAllocationMetrics = d.cfg.EnableProfiling
	d.node.BatchStore, err = batchstore.Open(filepath.Join(d.cfg.DataDir, "batches"))
	if err != nil {
		return err
	}
	return nil
}

func (d *service) recoverChain(ctx context.Context, cancel context.CancelFunc, validationPool *workpool.Pool) error {
	finalized, err := finalitylog.OpenForRecovery(filepath.Join(d.cfg.DataDir, "consensus"), validationPool)
	if err != nil {
		return err
	}
	defer finalized.Close()
	d.db, err = storage.OpenFinalizedFile(filepath.Join(d.cfg.DataDir, "chain"), finalized)
	if err != nil {
		return err
	}
	defer d.db.Close()
	finalized.ReleaseRecovery()
	log.Printf("recovery: indexed %d canonical blocks", d.db.Height())
	log.Printf("recovery: indexed %d finality records", finalized.Height())
	d.height = d.db.Height()
	if finalized.Height() > d.height {
		d.height = finalized.Height()
	}

	if err := d.pinUpgrades(); err != nil {
		return err
	}
	if err := d.restoreNode(validationPool); err != nil {
		return err
	}

	consensusDir := filepath.Join(d.cfg.DataDir, "consensus")
	if d.supervised {
		consensusDir = d.cfg.PairSlot
		d.node.BeforeConsensusPrune = d.fence.BeforePrune
	}
	guard, err := consensus.OpenVoteGuard(filepath.Join(consensusDir, "votes.json"))
	if err != nil {
		return err
	}
	indexPath := filepath.Join(d.cfg.DataDir, "transactions", "index.json")
	admissionPath := indexPath + ".admission.wal"
	if d.supervised {
		admissionPath = ""
	}
	proposalStore, err := consensus.OpenProposalStoreWithAdmissions(filepath.Join(consensusDir, "proposals.json"), admissionPath, func(txs []core.Transaction) []int64 {
		if d.node.Transactions == nil {
			return nil
		}
		return d.node.Transactions.SignatureOffsets(txs)
	})
	if err != nil {
		return err
	}
	releaseJournalWriters := consensus.KeepJournalWritersOpen(guard, proposalStore)
	defer func() {
		if err := releaseJournalWriters(); err != nil {
			log.Printf("closing consensus journal writers: %v", err)
		}
	}()
	evidenceStore, err := consensus.OpenEvidenceStore(filepath.Join(d.cfg.DataDir, "consensus", "evidence.json"))
	if err != nil {
		return err
	}
	if err = d.node.ConfigureConsensus(d.genesis.NetworkID, d.genesis.EpochLength(), finalized, guard, proposalStore, evidenceStore); err != nil {
		return err
	}
	if d.supervised {
		if err := d.fence.Check(d.db.Block); err != nil {
			return err
		}
	}
	log.Printf("recovery: finality verified at height %d", d.db.Height())
	if d.cfg.Managed {
		if err = d.node.Engine.RestoreRecentReceipts(d.cfg.DataDir, signing.Public(d.key)); err != nil {
			log.Printf("skipped local RPC receipt cache: %v", err)
		}
	}
	transactions, err := txindex.OpenWithBundleResolver(indexPath, d.node.ResolveAdmissionRecord)
	if err != nil {
		return err
	}
	defer transactions.Close()
	if err = d.node.SetTransactionIndex(transactions); err != nil {
		return err
	}
	d.db.ReleaseRecovery()
	finalized.SetAdmissionLookup(transactions.SignatureOffsets)
	finalized.SetBodyLookup(transactions.TransferOffsets)
	proposalStore.SetBodyLookup(transactions.TransferOffsets)

	return d.runNetwork(ctx, cancel)
}
