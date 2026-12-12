package core

import (
	"crypto/sha256"
	"runtime"
	"sync"
)

const maxParallelRoot = 8192

var rootLanes = make(chan struct{}, 2)
var rootBuffers = sync.Pool{New: func() any { return new([maxParallelRoot * sha256.Size]byte) }}

func parallelTransferRoot(txs []Transaction) (Hash, bool) {
	if len(txs) < 1024 || len(txs) > maxParallelRoot || txs[0].checked == nil || runtime.GOMAXPROCS(0) < 2 {
		return Hash{}, false
	}
	select {
	case rootLanes <- struct{}{}:
	default:
		return Hash{}, false
	}
	lanes := 2
	if len(txs) >= 2048 && runtime.GOMAXPROCS(0) >= 3 {
		select {
		case rootLanes <- struct{}{}:
			lanes++
		default:
		}
	}
	buf := rootBuffers.Get().(*[maxParallelRoot * sha256.Size]byte)
	compute := func(lo, hi int) {
		for i := lo; i < hi; i++ {
			id := txs[i].ID()
			copy(buf[i*sha256.Size:(i+1)*sha256.Size], id[:])
		}
	}
	var workers sync.WaitGroup
	for i := 1; i < lanes; i++ {
		workers.Go(func() { defer func() { <-rootLanes }(); compute(len(txs)*i/lanes, len(txs)*(i+1)/lanes) })
	}
	compute(0, len(txs)/lanes)
	workers.Wait()
	root := sha256.Sum256(buf[:len(txs)*sha256.Size])
	rootBuffers.Put(buf)
	return root, true
}
