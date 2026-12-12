package api

import (
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/state"
	"sync"
	"time"
)

const privacyScanRetention = 10 * time.Minute
const privacyScanCacheSize = 8

type privacyScanCheckpoint struct {
	root    core.Hash
	view    *state.PrivacyScanView
	height  uint64
	hash    string
	enabled bool
	created time.Time
}

type privacyScanCache struct {
	mu      sync.Mutex
	entries []privacyScanCheckpoint
}

func (c *privacyScanCache) get(root core.Hash, now time.Time) (privacyScanCheckpoint, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.entries {
		e := c.entries[i]
		if e.root == root && now.Sub(e.created) < privacyScanRetention {
			return e, true
		}
	}
	return privacyScanCheckpoint{}, false
}
func (c *privacyScanCache) put(e privacyScanCheckpoint) privacyScanCheckpoint {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.entries {
		old := c.entries[i]
		if old.root == e.root && e.created.Sub(old.created) < privacyScanRetention {
			return old
		}
	}
	kept := c.entries[:0]
	for _, old := range c.entries {
		if e.created.Sub(old.created) < privacyScanRetention {
			kept = append(kept, old)
		}
	}
	if len(kept) >= privacyScanCacheSize {
		copy(kept, kept[len(kept)-privacyScanCacheSize+1:])
		kept = kept[:privacyScanCacheSize-1]
	}
	c.entries = append(kept, e)
	return e
}
