package p2p

import (
	"errors"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

func encodePayload(msg wireMessage) ([]byte, error) {
	w := &binWriter{}
	if msg.Type == "finalized" || msg.Type == "proposal" {
		w.Grow(estimatedFrameCapacity(msg))
	}
	encodePayloadInto(w, msg)
	if w.err != nil {
		return nil, w.err
	}
	return w.Bytes(), nil
}

func encodePayloadInto(w *binWriter, msg wireMessage) {
	switch msg.Type {
	case "hello":
		w.text(msg.Protocol)
		w.text(msg.NetworkID)
		w.text(msg.GenesisHash)
		w.raw(msg.UpgradeHash[:])
		w.text(msg.NodeID)
		w.text(msg.Address)
		putStrings(w, msg.Peers)
		w.blob(msg.Nonce)
	case "node_challenge":
		if len(msg.Nonce) != 32 {
			w.err = errors.New("invalid node nonce")
		}
		w.raw(msg.Nonce)
	case "node_proof":
		w.blob(msg.Signature)
	case "auth":
		w.text(msg.NodeID)
		w.blob(msg.Signature)
	case "peers":
		putStrings(w, msg.Peers)
	case "tx":
		if msg.Transaction == nil {
			w.err = errors.New("missing transaction")
			return
		}
		putTransaction(w, *msg.Transaction)
	case "block":
		if msg.Block == nil {
			w.err = errors.New("missing block")
			return
		}
		putBlock(w, *msg.Block)
	case "get_blocks":
		w.u64(msg.FromHeight)
		w.u64(msg.ToHeight)
		w.text(msg.SyncSessionID)
		w.u64(msg.SyncRequestID)
		w.u64(msg.SyncGeneration)
	case "blocks":
		w.u32(uint32(len(msg.Blocks)))
		for _, b := range msg.Blocks {
			putBlock(w, b)
		}
	case "proposal":
		if msg.Proposal == nil {
			w.err = errors.New("missing proposal")
			return
		}
		putProposal(w, *msg.Proposal)
	case "vote":
		if msg.Vote == nil {
			w.err = errors.New("missing vote")
			return
		}
		putMessage(w, *msg.Vote)
	case "collector_vote":
		if msg.Vote == nil {
			w.err = errors.New("missing collector vote")
			return
		}
		putMessage(w, *msg.Vote)
		w.text(msg.CollectorID)
		w.i64(msg.VoteSentAtNS)
	case "certificate":
		if msg.Certificate == nil {
			w.err = errors.New("missing certificate")
			return
		}
		putCertificate(w, *msg.Certificate)
		w.i64(msg.ControlBuiltAtNS)
	case "evidence":
		if msg.Evidence == nil {
			w.err = errors.New("missing evidence")
			return
		}
		putMessage(w, msg.Evidence.First)
		putMessage(w, msg.Evidence.Second)
	case "finalized":
		if msg.Finalized == nil {
			w.err = errors.New("missing finalized block")
			return
		}
		putBlock(w, msg.Finalized.Block)
		putCertificate(w, msg.Finalized.Certificate)
	case "finalized_blocks":
		w.u64(msg.FromHeight)
		w.u64(msg.ToHeight)
		w.text(msg.SyncSessionID)
		w.u64(msg.SyncRequestID)
		w.u64(msg.SyncGeneration)
		w.u32(uint32(len(msg.FinalizedBlocks)))
		for _, v := range msg.FinalizedBlocks {
			putBlock(w, v.Block)
			putCertificate(w, v.Certificate)
		}
	case "batch_cert_inventory":
		if msg.CertificateInventory == nil {
			w.err = errors.New("missing certificate inventory")
			return
		}
		putCertificateInventory(w, *msg.CertificateInventory, false)
	case "batch_cert_need":
		if msg.CertificateNeed == nil {
			w.err = errors.New("missing certificate need")
			return
		}
		putCertificateInventory(w, *msg.CertificateNeed, true)
	case "batch_offer":
		if msg.BatchOffer == nil {
			w.err = errors.New("missing batch offer")
			return
		}
		putBatchOffer(w, *msg.BatchOffer)
	case "batch_request":
		if msg.BatchRequest == nil {
			w.err = errors.New("missing batch request")
			return
		}
		putBatchRequest(w, *msg.BatchRequest)
	case "batch_chunk":
		if msg.BatchChunk == nil {
			w.err = errors.New("missing batch chunk")
			return
		}
		putBatchChunk(w, *msg.BatchChunk)
	case "batch_transfer_complete":
		if msg.BatchComplete == nil {
			w.err = errors.New("missing batch completion")
			return
		}
		putBatchComplete(w, *msg.BatchComplete)
	case "batch_availability_ack", "batch_certificate", "bundle_manifest", "bundle_ready_ack", "bundle_certificate":
		if msg.BatchBlob == nil {
			w.err = errors.New("missing batch control payload")
			return
		}
		putBatchBlob(w, *msg.BatchBlob)
	case "get_batch":
		if msg.GetBatch == nil {
			w.err = errors.New("missing get batch")
			return
		}
		putGetBatch(w, *msg.GetBatch)
	case "batch_not_found":
		if msg.BatchNotFound == nil {
			w.err = errors.New("missing batch not found")
			return
		}
		putBatchNotFound(w, *msg.BatchNotFound)
	default:
		w.err = errors.New("invalid wire message type")
	}
}

func decodePayload(kind string, raw []byte) (wireMessage, error) {
	r := &binReader{raw: raw}
	m := wireMessage{Type: kind}
	switch kind {
	case "hello":
		m.Protocol = r.text(maxSmallField)
		m.NetworkID = r.text(maxSmallField)
		m.GenesisHash = r.text(maxSmallField)
		copy(m.UpgradeHash[:], r.take(32))
		m.NodeID = r.text(maxSmallField)
		m.Address = r.text(maxSmallField)
		m.Peers = getStrings(r)
		m.Nonce = r.blob(32)
	case "node_challenge":
		m.Nonce = r.take(32)
	case "node_proof":
		m.Signature = r.blob(signing.HybridSignatureSize)
	case "auth":
		m.NodeID = r.text(maxSmallField)
		m.Signature = r.blob(signing.HybridSignatureSize)
	case "peers":
		m.Peers = getStrings(r)
	case "tx":
		v := getTransaction(r)
		m.Transaction = &v
	case "block":
		v := getBlock(r)
		m.Block = &v
	case "get_blocks":
		m.FromHeight = r.u64()
		m.ToHeight = r.u64()
		m.SyncSessionID = r.text(maxSmallField)
		m.SyncRequestID = r.u64()
		m.SyncGeneration = r.u64()
	case "blocks":
		n := getCount(r)
		m.Blocks = make([]core.Block, 0, n)
		for i := uint32(0); i < n; i++ {
			m.Blocks = append(m.Blocks, getBlock(r))
		}
	case "proposal":
		v := getProposal(r)
		m.Proposal = &v
	case "vote":
		v := getMessage(r)
		m.Vote = &v
	case "collector_vote":
		v := getMessage(r)
		m.Vote = &v
		m.CollectorID = r.text(maxSmallField)
		m.VoteSentAtNS = r.i64()
	case "certificate":
		v := getCertificate(r)
		m.Certificate = &v
		m.ControlBuiltAtNS = r.i64()
	case "evidence":
		v := consensus.EquivocationEvidence{First: getMessage(r), Second: getMessage(r)}
		m.Evidence = &v
	case "finalized":
		v := consensus.FinalizedBlock{Block: getBlock(r), Certificate: getCertificate(r)}
		m.Finalized = &v
	case "finalized_blocks":
		m.FromHeight = r.u64()
		m.ToHeight = r.u64()
		m.SyncSessionID = r.text(maxSmallField)
		m.SyncRequestID = r.u64()
		m.SyncGeneration = r.u64()
		n := getCount(r)
		m.FinalizedBlocks = make([]consensus.FinalizedBlock, 0, n)
		for i := uint32(0); i < n; i++ {
			m.FinalizedBlocks = append(m.FinalizedBlocks, consensus.FinalizedBlock{Block: getBlock(r), Certificate: getCertificate(r)})
		}
	case "batch_cert_inventory":
		v := getCertificateInventory(r, false)
		m.CertificateInventory = &v
	case "batch_cert_need":
		v := getCertificateInventory(r, true)
		m.CertificateNeed = &v
	case "batch_offer":
		v := getBatchOffer(r)
		m.BatchOffer = &v
	case "batch_request":
		v := getBatchRequest(r)
		m.BatchRequest = &v
	case "batch_chunk":
		v := getBatchChunk(r)
		m.BatchChunk = &v
	case "batch_transfer_complete":
		v := getBatchComplete(r)
		m.BatchComplete = &v
	case "batch_availability_ack", "batch_certificate", "bundle_manifest", "bundle_ready_ack", "bundle_certificate":
		v := getBatchBlob(r, maxPayloadForKind(kind))
		m.BatchBlob = &v
	case "get_batch":
		v := getGetBatch(r)
		m.GetBatch = &v
	case "batch_not_found":
		v := getBatchNotFound(r)
		m.BatchNotFound = &v
	default:
		return wireMessage{}, errors.New("invalid wire message type")
	}
	if err := r.finish(); err != nil {
		return wireMessage{}, err
	}
	switch kind {
	case "batch_offer":
		return m, validateOffer(*m.BatchOffer)
	case "batch_request":
		return m, validateRequest(*m.BatchRequest)
	case "batch_chunk":
		return m, validateChunk(*m.BatchChunk)
	case "batch_transfer_complete":
		return m, validateComplete(*m.BatchComplete)
	case "batch_availability_ack", "batch_certificate", "bundle_manifest", "bundle_ready_ack", "bundle_certificate":
		return m, validateBlob(kind, *m.BatchBlob)
	case "get_batch":
		return m, validateGetBatch(*m.GetBatch)
	case "batch_not_found":
		return m, validateNotFound(*m.BatchNotFound)
	}
	return m, nil
}
