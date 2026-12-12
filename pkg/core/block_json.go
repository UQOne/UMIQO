package core

import (
	"encoding/base64"
	"encoding/json"
	"slices"
)

func (b Block) AppendJournalJSON(dst []byte) ([]byte, error) {
	header, err := json.Marshal(b.Header)
	if err != nil {
		return nil, err
	}
	size := len(header) + 128 + base64.StdEncoding.EncodedLen(len(b.Signature))
	for i := range b.Transactions {
		size += 640 + base64.StdEncoding.EncodedLen(len(b.Transactions[i].Signature))
	}
	dst = slices.Grow(dst, size)
	dst = append(dst, `{"header":`...)
	dst = append(dst, header...)
	dst = append(dst, `,"transactions":`...)
	if b.Transactions == nil {
		dst = append(dst, "null"...)
	} else {
		dst = append(dst, '[')
		for i := range b.Transactions {
			if i > 0 {
				dst = append(dst, ',')
			}
			tx := &b.Transactions[i]
			if entry := tx.cachedTransferEncoding(); entry != nil {
				if len(tx.Signature) == 0 {
					dst = append(dst, entry.jsonBody...)
					continue
				}
				dst = append(dst, entry.jsonBody[:len(entry.jsonBody)-1]...)
				dst = append(dst, `,"signature":"`...)
				dst = base64.StdEncoding.AppendEncode(dst, tx.Signature)
				dst = append(dst, '"', '}')
			} else {
				raw, err := json.Marshal(tx)
				if err != nil {
					return nil, err
				}
				dst = append(dst, raw...)
			}
		}
		dst = append(dst, ']')
	}
	dst = append(dst, `,"signature":`...)
	if b.Signature == nil {
		dst = append(dst, "null"...)
	} else {
		dst = append(dst, '"')
		dst = base64.StdEncoding.AppendEncode(dst, b.Signature)
		dst = append(dst, '"')
	}
	return append(dst, '}'), nil
}
