package node

import (
	"github.com/UQOne/UMIQO/pkg/core/edverify"
	"math"
	"runtime"
	"sort"
	"sync"
	"time"

	"github.com/UQOne/UMIQO/pkg/core"
)

type AdmissionDistribution struct {
	Count int     `json:"count"`
	P50   float64 `json:"p50"`
	P95   float64 `json:"p95"`
	Max   float64 `json:"max"`
	Sum   float64 `json:"sum"`
}
type AdmissionStageSummary struct {
	WallMS          AdmissionDistribution  `json:"wall_ms"`
	ProcessCPUMS    *AdmissionDistribution `json:"process_cpu_ms,omitempty"`
	DurableBytes    AdmissionDistribution  `json:"durable_payload_bytes"`
	AllocationCount *AdmissionDistribution `json:"allocation_count,omitempty"`
	BytesAllocated  *AdmissionDistribution `json:"bytes_allocated,omitempty"`
}
type admissionStageSample struct {
	wall, cpu, bytes  float64
	hasCPU            bool
	allocs, allocated float64
	hasAllocations    bool
}
type admissionStageRecorder struct {
	mu      sync.Mutex
	samples map[string]metricHistory[admissionStageSample]
}

func distribution(values []float64) AdmissionDistribution {
	if len(values) == 0 {
		return AdmissionDistribution{}
	}
	sort.Float64s(values)
	var sum float64
	for _, value := range values {
		sum += value
	}
	return AdmissionDistribution{Count: len(values), P50: values[int(math.Ceil(float64(len(values))*.5))-1], P95: values[int(math.Ceil(float64(len(values))*.95))-1], Max: values[len(values)-1], Sum: sum}
}

func (n *Node) admissionDurableBytes() uint64 {
	var total uint64
	if n.BatchStore != nil {
		s := n.BatchStore.Metrics()
		total += s.BytesWritten + s.ProofBytesWritten
	}
	if n.Transactions != nil {
		total += n.Transactions.AdmissionMetrics().BytesWritten
	}
	return total
}

func (n *Node) BeginAdmissionStage(name string) func() {
	start := time.Now()
	cpu, hasCPU := admissionProcessCPU()
	before := n.admissionDurableBytes()
	var memoryBefore runtime.MemStats
	if n.AdmissionAllocationMetrics {
		runtime.ReadMemStats(&memoryBefore)
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			endCPU, ok := admissionProcessCPU()
			after := n.admissionDurableBytes()
			s := admissionStageSample{wall: float64(time.Since(start)) / float64(time.Millisecond), hasCPU: hasCPU && ok && endCPU >= cpu}
			if s.hasCPU {
				s.cpu = endCPU - cpu
			}
			if after >= before {
				s.bytes = float64(after - before)
			}
			if n.AdmissionAllocationMetrics {
				var memoryAfter runtime.MemStats
				runtime.ReadMemStats(&memoryAfter)
				s.hasAllocations = true
				s.allocs = float64(memoryAfter.Mallocs - memoryBefore.Mallocs)
				s.allocated = float64(memoryAfter.TotalAlloc - memoryBefore.TotalAlloc)
			}
			n.admissionStages.mu.Lock()
			defer n.admissionStages.mu.Unlock()
			if n.admissionStages.samples == nil {
				n.admissionStages.samples = make(map[string]metricHistory[admissionStageSample])
			}
			if _, ok := n.admissionStages.samples[name]; !ok && len(n.admissionStages.samples) >= 32 {
				return
			}
			rows := n.admissionStages.samples[name]
			rows.add(256, s)
			n.admissionStages.samples[name] = rows
		})
	}
}
func (n *Node) measureAdmission(name string, fn func() error) error {
	end := n.BeginAdmissionStage(name)
	defer end()
	return fn()
}
func (n *Node) AdmissionStageMetrics() map[string]AdmissionStageSummary {
	n.admissionStages.mu.Lock()
	defer n.admissionStages.mu.Unlock()
	out := make(map[string]AdmissionStageSummary)
	for name, rows := range n.admissionStages.samples {
		var walls, cpus, bytes []float64
		var allocs, allocated []float64
		for s := range rows.all {
			walls = append(walls, s.wall)
			bytes = append(bytes, s.bytes)
			if s.hasCPU {
				cpus = append(cpus, s.cpu)
			}
			if s.hasAllocations {
				allocs = append(allocs, s.allocs)
				allocated = append(allocated, s.allocated)
			}
		}
		v := AdmissionStageSummary{WallMS: distribution(walls), DurableBytes: distribution(bytes)}
		if len(cpus) > 0 {
			d := distribution(cpus)
			v.ProcessCPUMS = &d
		}
		if len(allocs) > 0 {
			a, b := distribution(allocs), distribution(allocated)
			v.AllocationCount = &a
			v.BytesAllocated = &b
		}
		out[name] = v
	}
	return out
}

func (n *Node) AdmissionDiagnostics() map[string]any {
	out := map[string]any{"stages": n.AdmissionStageMetrics(), "sample_limit_per_stage": 256, "scope": "Samples include errors; overlapping stages are not additive. CPU and optional allocations are whole-process deltas, not exclusive phase measurements. Allocation snapshots are profiling-only and add observer overhead. Unavailable CPU is omitted. Bytes count successful batch/proof/admission payload writes, excluding consensus files and filesystem metadata. Low sample counts do not establish p95 acceptance."}
	out["transaction_signature_cache"] = core.TransactionSignatureCacheMetrics()
	out["validation_workers"] = n.AdmissionWorkers.Metrics()
	if n.Transactions != nil {
		out["admission_journal"] = n.Transactions.AdmissionMetrics()
	}
	if metrics := edverify.Metrics(); metrics != nil {
		out["ed25519_gpu"] = metrics
	}
	out["batch_overlap"] = n.batchOverlapMetrics()
	if n.BatchStore != nil {
		out["batch_store"] = n.BatchStore.Metrics()
	}
	return out
}
