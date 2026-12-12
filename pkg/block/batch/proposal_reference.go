package batch

import (
	"encoding/binary"
	"errors"
)

func DecodeProposalReference(raw []byte) (ProposalReference, error) {
	var p ProposalReference
	if len(raw) != 165 || raw[0] != Version {
		return p, errors.New("invalid proposal reference size/version")
	}
	p.Version = raw[0]
	copy(p.ChainContext[:], raw[1:33])
	p.Epoch = binary.BigEndian.Uint64(raw[33:41])
	p.DataSlot = binary.BigEndian.Uint64(raw[41:49])
	copy(p.ManifestHash[:], raw[49:81])
	copy(p.BundleCertificateID[:], raw[81:113])
	copy(p.OrderedBatchesRoot[:], raw[113:145])
	p.TotalTransactions = binary.BigEndian.Uint32(raw[145:149])
	p.TotalEncodedBytes = binary.BigEndian.Uint64(raw[149:157])
	p.TotalExecutionUnits = binary.BigEndian.Uint64(raw[157:165])
	if p.DataSlot == 0 || p.TotalTransactions == 0 || p.TotalTransactions > MaxBundleTransactions || p.TotalEncodedBytes > MaxBundleBytes || p.TotalExecutionUnits > MaxBundleExecutionUnits {
		return ProposalReference{}, errors.New("proposal reference exceeds bounds")
	}
	return p, nil
}
