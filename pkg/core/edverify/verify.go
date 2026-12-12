package edverify

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/fips140"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

const maxGroup = 4096
const maxRequest = 128

type operand [128]byte
type point [33]byte
type device interface {
	evaluate([]operand, []point) error
	close()
}

type Candidate struct {
	key       [32]byte
	signature [64]byte
	challenge [64]byte
}

var groupOrder = [32]byte{0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10}

func canonicalScalar(s []byte) bool {
	for i := len(groupOrder) - 1; i >= 0; i-- {
		if s[i] != groupOrder[i] {
			return s[i] < groupOrder[i]
		}
	}
	return false
}

func challenge(publicKey, message, signature []byte) (digest [64]byte) {
	h := sha512.New()
	h.Write(signature[:32])
	h.Write(publicKey)
	h.Write(message)
	h.Sum(digest[:0])
	return digest
}

func NewCandidate(publicKey, message, signature []byte) (Candidate, bool) {
	if len(publicKey) != 32 || len(signature) != 64 || !canonicalScalar(signature[32:]) {
		return Candidate{}, false
	}
	return Candidate{*(*[32]byte)(publicKey), *(*[64]byte)(signature), challenge(publicKey, message, signature)}, true
}

func (c Candidate) operand() (in operand) {
	copy(in[:32], c.key[:])
	copy(in[32:64], c.signature[32:])
	copy(in[64:], c.challenge[:])
	return in
}

func (c Candidate) matches(p point) bool { return p[0] == 1 && bytes.Equal(p[1:], c.signature[:32]) }

type request struct {
	items  []Candidate
	done   chan struct{}
	queued time.Time
}

type candidateSet struct {
	entries [4]atomic.Pointer[Candidate]
	next    uint8
}

func (s *candidateSet) remember(c Candidate) {
	s.entries[s.next].Store(&c)
	s.next = (s.next + 1) % uint8(len(s.entries))
}

func (s *candidateSet) matches(publicKey, message, signature []byte) bool {
	for i := range s.entries {
		c := s.entries[i].Load()
		if c == nil {
			break
		}
		if c.key == *(*[32]byte)(publicKey) && c.signature == *(*[64]byte)(signature) &&
			c.challenge == challenge(publicKey, message, signature) {
			return true
		}
	}
	return false
}

type accelerator struct {
	device                                      device
	requests                                    chan request
	stop, stopped                               chan struct{}
	cache                                       [8192]candidateSet
	groups, equations, accepted, hits, failures atomic.Uint64
	failed                                      atomic.Bool
}

var active atomic.Pointer[accelerator]

func Enabled() bool { w := active.Load(); return w != nil && !w.failed.Load() }

func Enable() (func(), error) {
	if fips140.Enabled() {
		return nil, errors.New("OpenCL verification unavailable in Go FIPS mode")
	}
	d, err := openDevice()
	if err != nil {
		return nil, err
	}
	if err = selfTest(d); err != nil {
		d.close()
		return nil, err
	}
	w := &accelerator{device: d, requests: make(chan request, 64), stop: make(chan struct{}), stopped: make(chan struct{})}
	if !active.CompareAndSwap(nil, w) {
		d.close()
		return nil, errors.New("Ed25519 accelerator already active")
	}
	go w.run()
	var once sync.Once
	return func() { once.Do(func() { active.CompareAndSwap(w, nil); close(w.stop); <-w.stopped }) }, nil
}

func selfTest(d device) error {
	var inputs [32]operand
	var expected [32]Candidate
	for i := range inputs {
		var seed [32]byte
		seed[0] = byte(i)
		sk := ed25519.NewKeyFromSeed(seed[:])
		msg := []byte{byte(i), 0, 1}
		signature := ed25519.Sign(sk, msg)
		if i%2 == 1 {
			msg[2] = 2
		}
		c, ok := NewCandidate(sk[32:], msg, signature)
		if !ok {
			return errors.New("invalid Ed25519 self-test fixture")
		}
		expected[i], inputs[i] = c, c.operand()
	}
	var out [32]point
	for range 4 {
		if err := d.evaluate(inputs[:], out[:]); err != nil {
			return err
		}
		for i, c := range expected {
			if c.matches(out[i]) != (i%2 == 0) {
				return errors.New("OpenCL Ed25519 equation self-test failed")
			}
		}
	}
	return nil
}

func Prime(ctx context.Context, items []Candidate) {
	w := active.Load()
	if w == nil || w.failed.Load() || len(items) == 0 || len(items) > maxRequest {
		return
	}
	if ctx.Err() != nil {
		return
	}
	r := request{items: append([]Candidate(nil), items...), done: make(chan struct{}), queued: time.Now()}
	select {
	case w.requests <- r:
	default:
		return
	}
	select {
	case <-r.done:
	case <-w.stop:
	case <-ctx.Done():
	}
}

func (w *accelerator) run() {
	defer close(w.stopped)
	defer w.device.close()
	var inputs [maxGroup]operand
	var out [maxGroup]point
	previousCount := 0
	for {
		var first request
		select {
		case <-w.stop:
			return
		case first = <-w.requests:
		}
		requests := []request{first}
		count := len(first.items)
		window := 350 * time.Microsecond
		if previousCount >= 256 {
			window = 6 * time.Millisecond
		}
		remaining := time.Until(first.queued.Add(window))
		timer := time.NewTimer(remaining)
	gather:
		for count <= maxGroup-maxRequest {
			if count >= 1024 || remaining <= 0 {
				select {
				case r := <-w.requests:
					requests = append(requests, r)
					count += len(r.items)
					continue
				default:
					break gather
				}
			}
			select {
			case r := <-w.requests:
				requests = append(requests, r)
				count += len(r.items)
			case <-timer.C:
				remaining = 0
			case <-w.stop:
				timer.Stop()
				return
			}
		}
		timer.Stop()
		previousCount = count
		if count >= 128 && !w.failed.Load() {
			i := 0
			for _, r := range requests {
				for _, c := range r.items {
					inputs[i] = c.operand()
					i++
				}
			}
			if err := w.device.evaluate(inputs[:count], out[:count]); err != nil {
				w.failures.Add(1)
				w.failed.Store(true)
			} else {
				w.groups.Add(1)
				w.equations.Add(uint64(count))
				i = 0
				var accepted uint64
				for _, r := range requests {
					for _, c := range r.items {
						if c.matches(out[i]) {
							w.slot(c.signature[:]).remember(c)
							accepted++
						}
						i++
					}
				}
				w.accepted.Add(accepted)
			}
		}
		for _, r := range requests {
			close(r.done)
		}
	}
}

func (w *accelerator) slot(signature []byte) *candidateSet {
	return &w.cache[int(binary.LittleEndian.Uint16(signature))%len(w.cache)]
}

func Cached(publicKey, message, signature []byte) bool {
	w := active.Load()
	if w == nil || w.failed.Load() || len(signature) != 64 || len(publicKey) != 32 {
		return false
	}
	if !w.slot(signature).matches(publicKey, message, signature) {
		return false
	}
	w.hits.Add(1)
	return true
}

func Metrics() map[string]uint64 {
	w := active.Load()
	if w == nil {
		return nil
	}
	return map[string]uint64{"groups": w.groups.Load(), "equations": w.equations.Load(), "matching_points": w.accepted.Load(), "cache_hits": w.hits.Load(), "device_errors": w.failures.Load()}
}
