package block

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/logix/uvm"
)

const cacheBlocks = 256
const maxReceiptBytes = 16 << 20

type cachedBlock struct {
	Height  uint64
	Hash    core.Hash
	Amounts []uint64      `json:",omitempty"`
	Full    []uvm.Receipt `json:",omitempty"`
}

func cacheMessage(pub []byte, chain core.Hash, body []byte) []byte {
	h := signing.SumFor(pub, body)
	msg := append([]byte("UMIQO_LOCAL_RECEIPT_CACHE\x00"), chain[:]...)
	return append(msg, h[:]...)
}

func (e *Engine) receiptIdentity(height uint64) (core.Hash, int, error) {
	if idx, ok := e.store.(interface {
		RecentBlockIdentity(uint64) (core.Hash, int, bool)
	}); ok {
		if hash, n, found := idx.RecentBlockIdentity(height); found {
			return hash, n, nil
		}
	}
	b, err := e.store.Block(height)
	if err != nil {
		return core.Hash{}, 0, err
	}
	return b.Hash(), len(b.Transactions), nil
}

func (e *Engine) SaveRecentReceipts(dir string, key signing.PrivateKey) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	var entries []json.RawMessage
	size := 2
	head := e.store.Height()
	for i := uint64(0); i < head && i < cacheBlocks; i++ {
		hash, n, err := e.receiptIdentity(head - i)
		if err != nil {
			return err
		}
		r := e.receipts[hash]
		if r == nil || n == 0 {
			continue
		}
		record, err := json.Marshal(cachedBlock{head - i, hash, r.amounts, r.full})
		if err != nil {
			return err
		}
		size += len(record) + 1
		if size > maxReceiptBytes {
			break
		}
		entries = append(entries, record)
	}
	body, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	sig, err := signing.Sign(key, cacheMessage(signing.Public(key), e.chainContext, body))
	if err != nil {
		return err
	}
	raw := binary.BigEndian.AppendUint32(nil, uint32(len(sig)))
	raw = append(raw, sig...)
	raw = append(raw, body...)
	file, err := os.CreateTemp(dir, ".receipts-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(raw); err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(file.Name(), filepath.Join(dir, "recent-receipts.cache"))
}

func (e *Engine) RestoreRecentReceipts(dir string, pub []byte) error {
	f, err := os.Open(filepath.Join(dir, "recent-receipts.cache"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	limit := int64(maxReceiptBytes + 4 + signing.HybridSignatureSize)
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return err
	}
	if len(data) < 4 || int64(len(data)) > limit {
		return fmt.Errorf("invalid receipt cache length")
	}
	n := int(binary.BigEndian.Uint32(data[:4]))
	if n <= 0 || n > len(data)-4 || n > signing.HybridSignatureSize {
		return fmt.Errorf("invalid receipt cache signature length")
	}
	body := data[4+n:]
	e.mu.Lock()
	defer e.mu.Unlock()
	if !signing.Verify(pub, cacheMessage(pub, e.chainContext, body), data[4:4+n]) {
		return fmt.Errorf("untrusted receipt cache")
	}
	var entries []cachedBlock
	if err = json.Unmarshal(body, &entries); err != nil {
		return err
	}
	if len(entries) > cacheBlocks {
		return fmt.Errorf("excess receipt history")
	}
	restored := make(map[core.Hash]*blockReceipts)
	for _, v := range entries {
		hash, count, err := e.receiptIdentity(v.Height)
		if err != nil || hash != v.Hash || len(v.Full)+len(v.Amounts) != count || len(v.Full) > 0 && len(v.Amounts) > 0 {
			return fmt.Errorf("receipt cache does not match canonical block %d", v.Height)
		}
		if e.receipts[v.Hash] == nil {
			restored[v.Hash] = &blockReceipts{amounts: v.Amounts, full: v.Full}
		}
	}
	for k, v := range restored {
		e.receipts[k] = v
	}
	return nil
}
