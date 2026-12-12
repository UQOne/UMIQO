package p2p

import (
	"bytes"
	"sync/atomic"
)

type trafficCounter struct {
	sentBytes      atomic.Uint64
	sentFrames     atomic.Uint64
	partialWrites  atomic.Uint64
	receivedBytes  atomic.Uint64
	receivedFrames atomic.Uint64
}

type TrafficCount struct {
	SentBytes      uint64 `json:"sent_bytes"`
	SentFrames     uint64 `json:"sent_frames"`
	PartialWrites  uint64 `json:"partial_writes"`
	ReceivedBytes  uint64 `json:"received_bytes"`
	ReceivedFrames uint64 `json:"received_frames"`
}

func (t *TCP) recordFrameWrite(raw []byte, written int) {
	if len(raw) < frameHeaderSize || !bytes.Equal(raw[:4], frameMagic[:]) || int(raw[5]) >= len(t.traffic) || written < 0 || written > len(raw) {
		return
	}
	m := &t.traffic[raw[5]]
	m.sentBytes.Add(uint64(written))
	if written == len(raw) {
		m.sentFrames.Add(1)
	} else {
		m.partialWrites.Add(1)
	}
}

func (t *TCP) recordFrameRead(kind string, size int) {
	code, ok := wireTypeCode[kind]
	if !ok || int(code) >= len(t.traffic) || size < 0 {
		return
	}
	m := &t.traffic[code]
	m.receivedBytes.Add(uint64(size))
	m.receivedFrames.Add(1)
}

func (t *TCP) TrafficByType() map[string]TrafficCount {
	out := map[string]TrafficCount{}
	for code := 1; code < len(t.traffic); code++ {
		m := &t.traffic[code]
		v := TrafficCount{m.sentBytes.Load(), m.sentFrames.Load(), m.partialWrites.Load(), m.receivedBytes.Load(), m.receivedFrames.Load()}
		if v != (TrafficCount{}) {
			out[wireCodeType[byte(code)]] = v
		}
	}
	return out
}

func TrafficDelta(after, before map[string]TrafficCount) map[string]TrafficCount {
	out := map[string]TrafficCount{}
	for kind, a := range after {
		b := before[kind]
		out[kind] = TrafficCount{a.SentBytes - b.SentBytes, a.SentFrames - b.SentFrames, a.PartialWrites - b.PartialWrites, a.ReceivedBytes - b.ReceivedBytes, a.ReceivedFrames - b.ReceivedFrames}
	}
	return out
}
