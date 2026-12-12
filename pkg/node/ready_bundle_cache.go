package node

import (
	"sync"

	"github.com/UQOne/UMIQO/pkg/block/batch"
	"github.com/UQOne/UMIQO/pkg/p2p/dataplane"
)

type readyBundleCache struct {
	mu    sync.Mutex
	items map[batch.ProposalReference]dataplane.VerifiedAdmission
	bytes int
}

func (c *readyBundleCache) put(ref batch.ProposalReference, v dataplane.VerifiedAdmission) {
	const maxBytes = 16 << 20
	size := v.PayloadBytes()
	if size == 0 || size > maxBytes {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.items[ref]; ok {
		return
	}
	if len(c.items) >= 8 || c.bytes+size > maxBytes {
		c.items = nil
		c.bytes = 0
	}
	if c.items == nil {
		c.items = make(map[batch.ProposalReference]dataplane.VerifiedAdmission)
	}
	c.items[ref] = v
	c.bytes += size
}

func (c *readyBundleCache) get(ref batch.ProposalReference) (dataplane.VerifiedAdmission, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.items[ref]
	return v, ok
}
