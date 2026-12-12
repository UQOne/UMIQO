package node

import "time"

type batchOverlapSpan struct {
	Sequence        uint64    `json:"batch_sequence"`
	ValidationStart time.Time `json:"validation_start"`
	ValidationEnd   time.Time `json:"validation_done"`
	DurableStart    time.Time `json:"durable_call_start"`
	DurableEnd      time.Time `json:"durable_call_done"`
}

func (n *Node) recordBatchOverlap(span batchOverlapSpan) {
	n.batchTraceMu.Lock()
	defer n.batchTraceMu.Unlock()
	if len(n.batchTrace) >= 256 {
		copy(n.batchTrace, n.batchTrace[1:])
		n.batchTrace = n.batchTrace[:255]
	}
	n.batchTrace = append(n.batchTrace, span)
}
func (n *Node) batchOverlapMetrics() any {
	n.batchTraceMu.Lock()
	spans := append([]batchOverlapSpan(nil), n.batchTrace...)
	n.batchTraceMu.Unlock()
	var overlap, validation time.Duration
	for i, a := range spans {
		validation += a.ValidationEnd.Sub(a.ValidationStart)
		for j, b := range spans {
			if i == j {
				continue
			}
			start := a.ValidationStart
			if b.DurableStart.After(start) {
				start = b.DurableStart
			}
			end := a.ValidationEnd
			if b.DurableEnd.Before(end) {
				end = b.DurableEnd
			}
			if end.After(start) {
				overlap += end.Sub(start)
			}
		}
	}
	ratio := float64(0)
	if validation > 0 {
		ratio = float64(overlap) / float64(validation)
	}
	return map[string]any{"spans": spans, "validation_overlap_ms": float64(overlap) / float64(time.Millisecond), "pipeline_overlap_ratio": ratio, "scope": "Successful batches; ratio is validation time intersecting another batch's durable-call span divided by total validation time. Durable calls include context-independent store work, not fsync alone. One writer; bounded last 256 samples."}
}
