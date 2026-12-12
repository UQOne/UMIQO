package core

import (
	"encoding/base64"
	"strconv"
	"sync/atomic"
)

type jsonChainPrefix struct {
	chain Hash
	bytes []byte
}

var transferPrefixes [16]atomic.Pointer[jsonChainPrefix]

func transferJSONPrefix(chain Hash) []byte {
	slot := &transferPrefixes[chain[0]%16]
	if prefix := slot.Load(); prefix != nil && prefix.chain == chain {
		return prefix.bytes
	}
	prefix := make([]byte, 0, 208)
	prefix = append(prefix, `{"format_version":4,"chain_context":[`...)
	for i, v := range chain {
		if i != 0 {
			prefix = append(prefix, ',')
		}
		prefix = strconv.AppendUint(prefix, uint64(v), 10)
	}
	prefix = append(prefix, `],"kind":3,"sender":"`...)
	slot.Store(&jsonChainPrefix{chain, prefix})
	return prefix
}

func (b *transferBody) unsignedJSON() []byte {
	raw := make([]byte, 0, 640)
	raw = append(raw, transferJSONPrefix(b.chain)...)
	raw = base64.StdEncoding.AppendEncode(raw, b.sender[:])
	raw = append(raw, `","sender_account_id":"`...)
	raw = base64.StdEncoding.AppendEncode(raw, b.owner[:])
	raw = append(raw, `","nonce":`...)
	raw = strconv.AppendUint(raw, b.nonce, 10)
	raw = append(raw, `,"fee":`...)
	raw = strconv.AppendUint(raw, b.fee, 10)
	raw = append(raw, `,"valid_until_height":`...)
	raw = strconv.AppendUint(raw, b.until, 10)
	raw = append(raw, `,"max_execution_units":`...)
	raw = strconv.AppendUint(raw, b.units, 10)
	raw = append(raw, `,"transfer":{"recipient":"`...)
	raw = base64.StdEncoding.AppendEncode(raw, b.recipient[:])
	raw = append(raw, `","amount":"`...)
	raw = strconv.AppendUint(raw, b.amount, 10)
	return append(raw, '"', '}', '}')
}
