package p2p

import (
	"errors"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

func boundFinalizedRange(response wireMessage) (wireMessage, error) {
	if response.Type != "finalized_blocks" {
		return wireMessage{}, errors.New("not a finalized range")
	}
	entries := response.FinalizedBlocks
	response.FinalizedBlocks = nil
	header, err := encodePayload(response)
	if err != nil {
		return wireMessage{}, err
	}
	remaining := maxMessageSize - len(header)
	if remaining < 0 {
		return wireMessage{}, errors.New("finalized range header exceeds frame limit")
	}
	count := 0
	for _, entry := range entries {
		w := &binWriter{}
		putBlock(w, entry.Block)
		putCertificate(w, entry.Certificate)
		if w.err != nil {
			return wireMessage{}, w.err
		}
		if count == 0 && w.Len() > remaining && signing.IsHybrid(entry.Block.Header.Proposer) {
			remaining = maxPayloadForKind(response.Type) - len(header)
		}
		if w.Len() > remaining {
			break
		}
		remaining -= w.Len()
		count++
	}
	if len(entries) > 0 && count == 0 {
		return wireMessage{}, errors.New("single finalized block exceeds wire frame limit")
	}
	response.FinalizedBlocks = entries[:count]
	return response, nil
}
