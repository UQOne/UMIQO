package p2p

import (
	"errors"
	"io"

	"github.com/UQOne/UMIQO/pkg/core"
)

const MaxCertificateInventory = 128
const maxCertificateInventoryPayload = 32 + 8 + 4 + MaxCertificateInventory*32

type CertificateInventory struct {
	ChainContext   core.Hash
	RequestID      uint64
	CertificateIDs []core.Hash
}

type CertificateNeed = CertificateInventory

func validateCertificateInventory(v CertificateInventory, allowEmpty bool) error {
	if v.RequestID == 0 {
		return errors.New("zero certificate inventory request ID")
	}
	if len(v.CertificateIDs) > MaxCertificateInventory || (!allowEmpty && len(v.CertificateIDs) == 0) {
		return errors.New("invalid certificate inventory count")
	}
	seen := make(map[core.Hash]struct{}, len(v.CertificateIDs))
	for _, id := range v.CertificateIDs {
		if id == (core.Hash{}) {
			return errors.New("zero certificate inventory ID")
		}
		if _, exists := seen[id]; exists {
			return errors.New("duplicate certificate inventory ID")
		}
		seen[id] = struct{}{}
	}
	return nil
}

func putCertificateInventory(w *binWriter, v CertificateInventory, allowEmpty bool) {
	if err := validateCertificateInventory(v, allowEmpty); err != nil {
		w.err = err
		return
	}
	w.raw(v.ChainContext[:])
	w.u64(v.RequestID)
	w.u32(uint32(len(v.CertificateIDs)))
	for _, id := range v.CertificateIDs {
		w.raw(id[:])
	}
}

func getCertificateInventory(r *binReader, allowEmpty bool) CertificateInventory {
	var v CertificateInventory
	copy(v.ChainContext[:], r.take(32))
	v.RequestID = r.u64()
	n := r.u32()
	if r.err != nil {
		return v
	}
	if n > MaxCertificateInventory || (!allowEmpty && n == 0) {
		r.err = errors.New("invalid certificate inventory count")
		return v
	}
	if uint64(n)*32 > uint64(len(r.raw)-r.off) {
		r.err = io.ErrUnexpectedEOF
		return v
	}
	v.CertificateIDs = make([]core.Hash, n)
	for i := range v.CertificateIDs {
		copy(v.CertificateIDs[i][:], r.take(32))
	}
	r.err = validateCertificateInventory(v, allowEmpty)
	return v
}
