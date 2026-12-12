package node

import (
	"errors"
	"time"
)

var ErrEmptyBlockDeferred = errors.New("empty block waiting for idle interval")

func (n *Node) SetEmptyBlockInterval(interval time.Duration) {
	if interval < 0 {
		interval = 0
	}
	n.emptyBlockInterval.Store(int64(interval))
	n.mu.Lock()
	if n.idleTimer != nil {
		n.idleTimer.Stop()
		n.idleTimer = nil
	}
	n.idleHeight = 0
	n.mu.Unlock()
}

func (n *Node) deferEmptyBlock(height uint64, now time.Time) bool {
	interval := time.Duration(n.emptyBlockInterval.Load())
	if interval <= 0 || height <= 1 {
		return false
	}
	parent, err := n.Store.Block(height - 1)
	if err != nil {
		return false
	}
	deadline := parent.Header.Timestamp.Add(interval)
	delay := deadline.Sub(now)
	if delay <= 0 {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.idleTimer != nil && n.idleHeight == height && n.idleDeadline.Equal(deadline) {
		return true
	}
	if n.idleTimer != nil {
		n.idleTimer.Stop()
	}
	n.idleHeight, n.idleDeadline = height, deadline
	n.idleTimer = time.AfterFunc(delay, func() {
		n.mu.Lock()
		current := n.idleHeight == height && n.idleDeadline.Equal(deadline)
		if current {
			n.idleTimer = nil
		}
		n.mu.Unlock()
		if current && n.Store.Height()+1 == height {
			n.signalProduction()
		}
	})
	return true
}
