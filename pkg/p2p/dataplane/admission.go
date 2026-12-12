package dataplane

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/UQOne/UMIQO/pkg/block/batch"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/workpool"
	"github.com/UQOne/UMIQO/pkg/p2p"
)

type VerifiedAdmission struct {
	payload   string
	chain     core.Hash
	epoch     uint64
	setHash   core.Hash
	reference batch.ProposalReference
	root      core.Hash
	count     uint32
	ids       []core.Hash
}

func ResolveAndPersistAdmission(proof BundleProof, store ProofStore, chain core.Hash, epoch uint64, set batch.ValidatorSet) (VerifiedAdmission, error) {
	return ResolveAndPersistAdmissionWithPool(proof, store, chain, epoch, set, nil)
}

func ResolveAndPersistAdmissionWithPool(proof BundleProof, store ProofStore, chain core.Hash, epoch uint64, set batch.ValidatorSet, pool *workpool.Pool) (VerifiedAdmission, error) {
	v, err := resolveAdmissionArtifactWithPool(proof, store, chain, epoch, set, pool)
	if err != nil {
		return VerifiedAdmission{}, err
	}
	if err := persistResolvedProof(proof, store, v.root); err != nil {
		return VerifiedAdmission{}, err
	}
	return v, nil
}

func (v VerifiedAdmission) PayloadBytes() int                  { return len(v.payload) }
func (v VerifiedAdmission) TransactionIDs() []core.Hash        { return append([]core.Hash(nil), v.ids...) }
func (v VerifiedAdmission) TransactionsRoot() core.Hash        { return v.root }
func (v VerifiedAdmission) Reference() batch.ProposalReference { return v.reference }
func (v VerifiedAdmission) TransactionCount() uint32           { return v.count }
func (v VerifiedAdmission) ValidatorSetHash() core.Hash        { return v.setHash }
func (v VerifiedAdmission) IsComplete() bool {
	return v.payload != "" && v.count == v.reference.TotalTransactions
}
func (v VerifiedAdmission) Complete() bool { return v.IsComplete() }

func (v VerifiedAdmission) Transactions() ([]core.Transaction, error) {
	return v.TransactionsWithPool(nil)
}

func (v VerifiedAdmission) TransactionsWithPool(pool *workpool.Pool) ([]core.Transaction, error) {
	if v.payload == "" {
		return nil, errors.New("uninitialized verified admission")
	}
	return decodeAdmissionTransactionsWithPool([]byte(v.payload), pool)
}

func (v VerifiedAdmission) CheckContext(chain core.Hash, epoch uint64, setHash core.Hash) error {
	if v.payload == "" || v.chain != chain || v.epoch != epoch || v.setHash != setHash {
		return errors.New("verified admission canonical context mismatch")
	}
	return nil
}

func (v VerifiedAdmission) Without(ids map[core.Hash]bool) (VerifiedAdmission, error) {
	if v.payload == "" {
		return VerifiedAdmission{}, errors.New("uninitialized verified admission")
	}
	raw := make([]byte, 4, len(v.payload))
	pendingIDs := make([]core.Hash, 0, len(v.ids))
	remaining := v.payload[4:]
	root := sha256.New()
	for _, id := range v.ids {
		size := int(binary.BigEndian.Uint32([]byte(remaining[:4]))) + 4
		if !ids[id] {
			raw = append(raw, remaining[:size]...)
			pendingIDs = append(pendingIDs, id)
			root.Write(id[:])
		}
		remaining = remaining[size:]
	}
	binary.BigEndian.PutUint32(raw, uint32(len(pendingIDs)))
	v.payload = string(raw)
	copy(v.root[:], root.Sum(nil))
	v.count = uint32(len(pendingIDs))
	v.ids = pendingIDs
	return v, nil
}

func encodeAdmissionTransactions(txs []core.Transaction) ([]byte, error) {
	return encodeAdmissionTransactionsWithPool(txs, nil)
}

func encodeAdmissionTransactionsWithPool(txs []core.Transaction, pool *workpool.Pool) ([]byte, error) {
	if len(txs) > batch.MaxBundleTransactions {
		return nil, errors.New("admission transaction limit")
	}
	raw := make([]byte, 4)
	binary.BigEndian.PutUint32(raw, uint32(len(txs)))
	frames := make([][]byte, len(txs))
	if err := pool.Run(len(txs), func(i int) error {
		body, err := p2p.EncodeBinaryTransaction(txs[i])
		frames[i] = body
		return err
	}); err != nil {
		return nil, err
	}
	for _, body := range frames {
		if len(body) > batch.MaxBatchBytes || len(raw)+4+len(body) > batch.MaxBundleBytes+4 {
			return nil, errors.New("admission payload limit")
		}
		raw = binary.BigEndian.AppendUint32(raw, uint32(len(body)))
		raw = append(raw, body...)
	}
	return raw, nil
}

func decodeAdmissionTransactions(raw []byte) ([]core.Transaction, error) {
	return decodeAdmissionTransactionsWithPool(raw, nil)
}

func decodeAdmissionTransactionsWithPool(raw []byte, pool *workpool.Pool) ([]core.Transaction, error) {
	if len(raw) < 4 || len(raw) > batch.MaxBundleBytes+4 {
		return nil, errors.New("invalid admission payload length")
	}
	count := binary.BigEndian.Uint32(raw)
	raw = raw[4:]
	if count > batch.MaxBundleTransactions || uint64(count)*4 > uint64(len(raw)) {
		return nil, errors.New("invalid admission count")
	}
	txs := make([]core.Transaction, count)
	frames := make([][]byte, count)
	for i := uint32(0); i < count; i++ {
		if len(raw) < 4 {
			return nil, errors.New("truncated admission frame")
		}
		size := binary.BigEndian.Uint32(raw)
		raw = raw[4:]
		if size > batch.MaxBatchBytes || uint64(size) > uint64(len(raw)) {
			return nil, errors.New("invalid admission frame size")
		}
		frames[i] = raw[:size]
		raw = raw[size:]
	}
	if len(raw) != 0 {
		return nil, errors.New("trailing admission payload")
	}
	if err := pool.Run(len(frames), func(i int) error {
		tx, err := p2p.DecodeBinaryTransaction(frames[i])
		txs[i] = tx
		return err
	}); err != nil {
		return nil, err
	}
	return txs, nil
}
