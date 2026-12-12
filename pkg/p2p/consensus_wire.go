package p2p

import (
	"errors"

	"github.com/UQOne/UMIQO/pkg/consensus"
)

func messageTypeCode(t consensus.MessageType) byte {
	switch t {
	case consensus.MessageProposal:
		return 1
	case consensus.MessageVote:
		return 2
	case consensus.MessagePrevote:
		return 3
	case consensus.MessagePrecommit:
		return 4
	default:
		return 0
	}
}

func decodeMessageType(v byte) (consensus.MessageType, error) {
	switch v {
	case 1:
		return consensus.MessageProposal, nil
	case 2:
		return consensus.MessageVote, nil
	case 3:
		return consensus.MessagePrevote, nil
	case 4:
		return consensus.MessagePrecommit, nil
	}
	return "", errors.New("invalid consensus message type")
}

func putMessage(w *binWriter, m consensus.Message) {
	w.u8(m.ConsensusVersion)
	w.raw(m.ChainContext[:])
	w.text(m.NetworkID)
	w.u64(m.Epoch)
	w.u64(m.Height)
	w.u32(m.Round)
	w.raw(m.ValidatorSetHash[:])
	w.raw(m.BlockHash[:])
	w.raw(m.ValidQCID[:])
	w.blob(m.ValidatorID)
	w.u8(messageTypeCode(m.Type))
	w.blob(m.Signature)
}

func getMessage(r *binReader) consensus.Message {
	m := consensus.Message{ConsensusVersion: r.u8()}
	copy(m.ChainContext[:], r.take(32))
	m.NetworkID, m.Epoch, m.Height, m.Round = r.text(maxSmallField), r.u64(), r.u64(), r.u32()
	copy(m.ValidatorSetHash[:], r.take(32))
	copy(m.BlockHash[:], r.take(32))
	copy(m.ValidQCID[:], r.take(32))
	m.ValidatorID = r.blob(maxSmallField)
	code := r.u8()
	m.Type, r.err = decodeMessageType(code)
	m.Signature = r.blob(maxSmallField)
	return m
}

func putCertificate(w *binWriter, c consensus.Certificate) {
	w.u8(c.ConsensusVersion)
	w.raw(c.ChainContext[:])
	w.text(c.NetworkID)
	w.u64(c.Epoch)
	w.u64(c.Height)
	w.u32(c.Round)
	w.raw(c.BlockHash[:])
	w.raw(c.ValidatorSetHash[:])
	w.blob(c.SignerBitmap)
	w.u8(messageTypeCode(c.Phase))
	w.u64(c.SignedStake)
	w.u64(c.TotalStake)
	w.u32(uint32(len(c.Votes)))
	for _, v := range c.Votes {
		putMessage(w, v)
	}
}

func getCertificate(r *binReader) consensus.Certificate {
	c := consensus.Certificate{ConsensusVersion: r.u8()}
	copy(c.ChainContext[:], r.take(32))
	c.NetworkID, c.Epoch, c.Height, c.Round = r.text(maxSmallField), r.u64(), r.u64(), r.u32()
	copy(c.BlockHash[:], r.take(32))
	copy(c.ValidatorSetHash[:], r.take(32))
	c.SignerBitmap = r.blob(maxSmallField)
	c.Phase, r.err = decodeMessageType(r.u8())
	c.SignedStake = r.u64()
	c.TotalStake = r.u64()
	n := r.u32()
	if n > maxVectorItems {
		r.err = errors.New("too many certificate votes")
		return c
	}
	c.Votes = make([]consensus.Message, 0, n)
	for i := uint32(0); i < n; i++ {
		c.Votes = append(c.Votes, getMessage(r))
	}
	return c
}
