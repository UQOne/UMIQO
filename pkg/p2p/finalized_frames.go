package p2p

import (
	"encoding/binary"
	"sync"
)

const finalizedCacheLimit = 96 << 20

type finalizedFrame struct {
	h   uint64
	raw []byte
}
type finalizedFrames struct {
	mu     sync.Mutex
	frames []finalizedFrame
	bytes  int
}

func (c *finalizedFrames) remember(height uint64, raw []byte) {
	if height == 0 || len(raw) <= frameHeaderSize || cap(raw) > finalizedCacheLimit {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if n := len(c.frames); n > 0 && height <= c.frames[n-1].h {
		return
	}
	for len(c.frames) >= 64 || c.bytes+cap(raw) > finalizedCacheLimit {
		c.bytes -= cap(c.frames[0].raw)
		c.frames[0] = finalizedFrame{}
		c.frames = c.frames[1:]
	}
	c.frames = append(c.frames, finalizedFrame{height, raw})
	c.bytes += cap(raw)
}

func (c *finalizedFrames) page(msg wireMessage) []byte {
	if msg.Type != "finalized_blocks" || msg.FromHeight == 0 || msg.ToHeight < msg.FromHeight || len(msg.FinalizedBlocks) != 0 {
		return nil
	}
	header, err := marshalWire(msg)
	if err != nil {
		return nil
	}
	size := len(header)
	var parts [32][]byte
	count := 0
	c.mu.Lock()
	for _, f := range c.frames {
		if f.h < msg.FromHeight {
			continue
		}
		if f.h != msg.FromHeight+uint64(count) || f.h > msg.ToHeight || count == len(parts) {
			break
		}
		payload := f.raw[frameHeaderSize:]
		if size+len(payload)-frameHeaderSize > maxMessageSize {
			break
		}
		parts[count] = payload
		count++
		size += len(payload)
	}
	c.mu.Unlock()
	if count == 0 {
		return nil
	}
	raw := make([]byte, len(header), size)
	copy(raw, header)
	binary.BigEndian.PutUint32(raw[len(header)-4:], uint32(count))
	for _, p := range parts[:count] {
		raw = append(raw, p...)
	}
	binary.BigEndian.PutUint32(raw[8:12], uint32(size-frameHeaderSize))
	return raw
}
