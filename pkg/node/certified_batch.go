package node

import (
	"bytes"
	"errors"
	"time"

	"github.com/UQOne/UMIQO/pkg/block/batch"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/p2p/dataplane"
	"github.com/UQOne/UMIQO/pkg/storage/txindex"
)

type ManifestRequest struct {
	Manifest     batch.Manifest      `json:"manifest"`
	Certificates []batch.Certificate `json:"certificates"`
}

func (n *Node) batchContext(slot uint64) (batch.ValidatorSet, uint64, error) {
	height := n.Store.Height() + 1
	if n.BatchStore == nil || !signing.ValidKey(n.Key) || n.EpochLength == 0 || !core.ValidChainContext(n.ChainContext) || slot == 0 ||
		(slot > height && slot-height > 32) || (slot < height && height-slot > 64) || n.epoch(slot) != n.epoch(height) {
		return batch.ValidatorSet{}, 0, errors.New("batch storage unavailable or data slot outside canonical epoch/window")
	}
	committee, err := n.committeeForHeight(height)
	if err != nil {
		return batch.ValidatorSet{}, 0, err
	}
	set, err := batch.NewValidatorSet(committee)
	return set, n.epoch(height), err
}

func (n *Node) AcceptBatchData(value batch.Batch) (batch.AvailabilityAck, error) {
	n.batchSlotsOnce.Do(func() { n.batchSlots = make(chan struct{}, 8) })
	select {
	case n.batchSlots <- struct{}{}:
		defer func() { <-n.batchSlots }()
	default:
		return batch.AvailabilityAck{}, errors.New("batch pipeline full")
	}
	set, epoch, err := n.batchContext(value.Header.DataSlot)
	if err != nil {
		return batch.AvailabilityAck{}, err
	}
	author, local := false, false
	for _, v := range set.Validators {
		author = author || bytes.Equal(v.ID, value.Header.AuthorValidatorID)
		local = local || bytes.Equal(v.ID, signing.Public(n.Key))
	}
	if !author || !local {
		return batch.AvailabilityAck{}, errors.New("batch author or availability signer is not active")
	}
	endValidation := n.BeginAdmissionStage("batch_validation")
	defer endValidation()
	validationStart := time.Now()
	verified, err := batch.ValidateOwnedWithPool(value, n.ChainContext, epoch, value.Header.DataSlot, n.AdmissionWorkers)
	validationEnd := time.Now()
	if err != nil {
		return batch.AvailabilityAck{}, err
	}
	value, err = verified.Batch()
	if err != nil {
		return batch.AvailabilityAck{}, err
	}
	for _, tx := range value.Transactions {
		if err = n.Engine.CheckSignaturePolicy(tx); err != nil {
			return batch.AvailabilityAck{}, err
		}
		if err = tx.CheckChainWindow(n.ChainContext, n.Store.Height()+1, n.MaxTxTTLBlocks, true); err != nil {
			return batch.AvailabilityAck{}, err
		}
	}
	endValidation()
	endWait := n.BeginAdmissionStage("batch_durable_queue_wait")
	n.batchMu.Lock()
	endWait()
	defer n.batchMu.Unlock()
	currentSet, currentEpoch, err := n.batchContext(value.Header.DataSlot)
	if err != nil {
		return batch.AvailabilityAck{}, err
	}
	if currentSet.Hash != set.Hash || currentEpoch != epoch {
		return batch.AvailabilityAck{}, errors.New("batch canonical context changed during validation")
	}
	for _, tx := range value.Transactions {
		if err := tx.CheckChainWindow(n.ChainContext, n.Store.Height()+1, n.MaxTxTTLBlocks, true); err != nil {
			return batch.AvailabilityAck{}, err
		}
	}
	durableStart := time.Now()
	if err = n.measureAdmission("batch_durable_write", func() error {
		if n.BatchGroupCommit {
			n.batchMu.Unlock()
			defer n.batchMu.Lock()
			_, err := n.BatchStore.PutValidatedBatchGrouped(verified)
			return err
		}
		_, err := n.BatchStore.PutValidatedBatch(verified)
		return err
	}); err != nil {
		return batch.AvailabilityAck{}, err
	}
	durableEnd := time.Now()
	currentSet, currentEpoch, err = n.batchContext(value.Header.DataSlot)
	if err != nil {
		return batch.AvailabilityAck{}, err
	}
	if currentSet.Hash != set.Hash || currentEpoch != epoch {
		return batch.AvailabilityAck{}, errors.New("batch canonical context changed during durability")
	}
	for _, tx := range value.Transactions {
		if err := tx.CheckChainWindow(n.ChainContext, n.Store.Height()+1, n.MaxTxTTLBlocks, true); err != nil {
			return batch.AvailabilityAck{}, err
		}
	}
	n.recordBatchOverlap(batchOverlapSpan{Sequence: value.Header.Sequence, ValidationStart: validationStart, ValidationEnd: validationEnd, DurableStart: durableStart, DurableEnd: durableEnd})
	endAck := n.BeginAdmissionStage("batch_ack_sign")
	defer endAck()
	return batch.NewValidatedAck(verified, n.Key)
}

func (n *Node) SignBatchManifest(request ManifestRequest) (batch.ManifestAck, error) {
	endWait := n.BeginAdmissionStage("manifest_lock_wait")
	n.batchMu.Lock()
	endWait()
	defer n.batchMu.Unlock()
	m := request.Manifest
	set, epoch, err := n.batchContext(m.DataSlot)
	if err != nil {
		return batch.ManifestAck{}, err
	}
	if m.ChainContext != n.ChainContext || m.Epoch != epoch || len(m.OrderedBatchHashes) == 0 || len(m.OrderedBatchHashes) > batch.MaxBundleBatches || len(request.Certificates) != len(m.OrderedBatchHashes) {
		return batch.ManifestAck{}, errors.New("invalid manifest bounds/context")
	}
	active := false
	for _, v := range set.Validators {
		active = active || bytes.Equal(v.ID, signing.Public(n.Key))
	}
	if !active {
		return batch.ManifestAck{}, errors.New("inactive manifest signer")
	}
	endLoad := n.BeginAdmissionStage("manifest_body_load")
	defer endLoad()
	values := make(map[core.Hash]batch.Validated, len(m.OrderedBatchHashes))
	certs := make(map[core.Hash]batch.Certificate, len(request.Certificates))
	for _, c := range request.Certificates {
		certs[c.ID()] = c
	}
	for _, h := range m.OrderedBatchHashes {
		v, getErr := n.BatchStore.GetValidatedBatch(h)
		if getErr != nil {
			return batch.ManifestAck{}, getErr
		}
		values[h] = v
	}
	endLoad()
	if err = n.measureAdmission("manifest_validation", func() error { return m.ValidateValidated(values, certs, set) }); err != nil {
		return batch.ManifestAck{}, err
	}
	endWrite := n.BeginAdmissionStage("manifest_durable_write")
	defer endWrite()
	if err = n.BatchStore.PutCertificates(request.Certificates); err != nil {
		return batch.ManifestAck{}, err
	}
	if _, err = n.BatchStore.PutManifest(m); err != nil {
		return batch.ManifestAck{}, err
	}
	endWrite()
	endAck := n.BeginAdmissionStage("manifest_ack_sign")
	defer endAck()
	return batch.NewManifestAck(m, n.Key)
}

func (n *Node) AcceptCertifiedBundle(proof dataplane.BundleProof) error {
	if n.Transactions == nil {
		return errors.New("durable transaction index required for certified admission")
	}
	endWait := n.BeginAdmissionStage("proof_lock_wait")
	n.batchMu.Lock()
	endWait()
	defer n.batchMu.Unlock()
	const maxPipelineDepth = uint64(4)
	head := n.Store.Height()
	if proof.Reference.DataSlot > head+maxPipelineDepth {
		return errors.New("future data slot exceeds bundle pipeline depth")
	}
	set, epoch, err := n.batchContext(proof.Reference.DataSlot)
	if err != nil {
		return err
	}
	var verified dataplane.VerifiedAdmission
	err = n.measureAdmission("proof_verify_and_persist", func() error {
		var e error
		verified, e = dataplane.ResolveAndPersistAdmissionWithPool(proof, n.BatchStore, n.ChainContext, epoch, set, n.AdmissionWorkers)
		return e
	})
	if err != nil {
		return err
	}
	current, currentEpoch, err := n.batchContext(proof.Reference.DataSlot)
	if err != nil {
		return err
	}
	if currentEpoch != epoch || current.Hash != set.Hash {
		return errors.New("canonical batch epoch changed during validation")
	}
	if err = verified.CheckContext(n.ChainContext, currentEpoch, current.Hash); err != nil {
		return err
	}
	completeArtifact := verified
	finalized := make(map[core.Hash]bool)
	for _, id := range verified.TransactionIDs() {
		if n.Transactions != nil {
			if record, ok := n.Transactions.Lifecycle(id); ok && record.Status == txindex.Finalized {
				finalized[id] = true
			}
		}
	}
	if len(finalized) > 0 {
		verified, err = verified.Without(finalized)
		if err != nil {
			return err
		}
	}
	pending, err := verified.TransactionsWithPool(n.AdmissionWorkers)
	if err != nil {
		return err
	}
	if len(pending) == 0 {
		return nil
	}
	targetHeight := n.Store.Height() + 1
	if proof.Reference.DataSlot > targetHeight {
		targetHeight = proof.Reference.DataSlot
	}
	if !validAdmissionSlot(proof.Reference.DataSlot, targetHeight, epoch, n.EpochLength) {
		return errors.New("admission epoch or slot window advanced during preparation")
	}
	if err = n.measureAdmission("transaction_context_validation", func() error {
		for _, tx := range pending {
			if err := n.Engine.CheckSignaturePolicy(tx); err != nil {
				return err
			}
			if tx.Kind == core.TxShielded {
				return errors.New("privacy/v1 is not supported in certified batches yet")
			}
			if e := tx.CheckChainWindow(n.ChainContext, targetHeight, n.MaxTxTTLBlocks, true); e != nil {
				return e
			}
		}
		return nil
	}); err != nil {
		return err
	}
	if err := n.measureAdmission("admission_retain", func() error { return n.BatchStore.RetainAdmission(completeArtifact.Reference()) }); err != nil {
		return err
	}
	if err := n.measureAdmission("admission_wal", func() error {
		return n.Transactions.ReceivedCertifiedBundleMeasured(completeArtifact, targetHeight, n.measureAdmission)
	}); err != nil {
		return err
	}
	if err := n.measureAdmission("mempool_registration", func() error { return n.Pool.AddCertifiedBundleForHeight(verified, targetHeight) }); err != nil {
		_ = n.Transactions.SetStatusIDs(verified.TransactionIDs(), txindex.Rejected, err.Error())
		return err
	}
	if err := n.Transactions.SetStatusIDs(verified.TransactionIDs(), txindex.Mempool, ""); err != nil {
		n.Pool.RemoveIDs(verified.TransactionIDs())
		return err
	}
	n.removeFinalizedBundleIDs(verified.TransactionIDs())
	n.readyBundles.put(proof.Reference, completeArtifact)
	n.scheduleChildPrebuildFromCandidates()
	n.signalCurrentBundleReady()
	return nil
}

func (n *Node) removeFinalizedBundleIDs(ids []core.Hash) {
	var finalized []core.Hash
	for _, id := range ids {
		if record, ok := n.Transactions.Lifecycle(id); ok && record.Status == txindex.Finalized {
			finalized = append(finalized, id)
		}
	}
	n.Pool.RemoveIDs(finalized)
}

func (n *Node) removeFinalizedBundleTransactions(txs []core.Transaction) {
	var finalized []core.Transaction
	for _, tx := range txs {
		if record, ok := n.Transactions.Lifecycle(tx.ID()); ok && record.Status == txindex.Finalized {
			finalized = append(finalized, tx)
		}
	}
	n.Pool.Remove(finalized)
}
