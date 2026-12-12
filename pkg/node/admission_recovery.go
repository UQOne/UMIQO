package node

import (
	"errors"

	"github.com/UQOne/UMIQO/pkg/block/batch"
	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/p2p/dataplane"
	"github.com/UQOne/UMIQO/pkg/storage/txindex"
)

func validAdmissionSlot(slot, target, epoch, epochLength uint64) bool {
	return slot != 0 && target != 0 && epochLength != 0 && slot <= target && target-slot <= 64 && (slot-1)/epochLength == epoch && (target-1)/epochLength == epoch
}

func (n *Node) ResolveAdmissionRecord(r txindex.AdmissionRecordV1) (dataplane.VerifiedAdmission, error) {
	fail := func(err error) (dataplane.VerifiedAdmission, error) { return dataplane.VerifiedAdmission{}, err }
	ref := r.Reference
	head := n.Store.Height()
	if n.BatchStore == nil || ref.ChainContext != n.ChainContext || !validAdmissionSlot(ref.DataSlot, r.TargetHeight, ref.Epoch, n.EpochLength) || (r.TargetHeight > head && r.TargetHeight-head > 4) {
		return fail(errors.New("invalid durable bundle chain/epoch/height context"))
	}
	history, ok := n.Engine.ValidatorSet(ref.Epoch)
	if !ok {
		return fail(errors.New("canonical historical validator set missing for admission"))
	}
	validators := make([]consensus.ValidatorRecord, 0, len(history.Validators))
	for _, v := range history.Validators {
		validators = append(validators, consensus.ValidatorRecord{ID: v.ConsensusKey, Stake: v.VotingWeight, ServiceScore: 10000, Active: true})
	}
	set, err := batch.NewValidatorSet(validators)
	if err != nil {
		return fail(err)
	}
	if set.Hash != history.ValidatorSetHash || set.Hash != r.ValidatorSetHash {
		return fail(errors.New("durable admission canonical validator set mismatch"))
	}
	artifact, err := dataplane.RecoverAdmission(ref, n.BatchStore, n.ChainContext, ref.Epoch, set, n.AdmissionWorkers)
	if err != nil {
		return fail(err)
	}
	n.readyBundles.put(ref, artifact)
	return artifact, nil
}
