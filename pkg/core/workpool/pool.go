package workpool

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

type Metrics struct {
	PeakBatchWorkers int     `json:"peak_batch_workers"`
	Workers          int     `json:"workers"`
	Runs             uint64  `json:"runs"`
	Tasks            uint64  `json:"tasks"`
	WallMS           float64 `json:"wall_ms"`
	QueueWaitMS      float64 `json:"queue_wait_ms"`
	BusyMS           float64 `json:"worker_busy_ms"`
	TasksPerSecond   float64 `json:"tasks_per_second"`
	Utilization      float64 `json:"worker_utilization"`
}

type Pool struct {
	workers      int
	slots        chan struct{}
	laneJobs     chan func()
	laneMu       sync.Mutex
	liveLanes    int
	mu           sync.Mutex
	activeGroups int
	lastWall     time.Time
	metrics      Metrics
}

func New(workers int) (*Pool, error) {
	if workers < 1 || workers > 16 {
		return nil, fmt.Errorf("admission workers must be in [1,16]")
	}
	return &Pool{workers: workers, slots: make(chan struct{}, workers), laneJobs: make(chan func(), workers), metrics: Metrics{Workers: workers}}, nil
}

func (p *Pool) submitLane(job func()) {
	p.laneMu.Lock()
	if p.liveLanes < p.workers-1 {
		p.liveLanes++
		go p.serveLanes()
	}
	p.laneJobs <- job
	p.laneMu.Unlock()
}

func (p *Pool) serveLanes() {
	const idle = time.Second
	timer := time.NewTimer(idle)
	defer timer.Stop()
	for {
		select {
		case job := <-p.laneJobs:
			job()
		case <-timer.C:
			p.laneMu.Lock()
			if len(p.laneJobs) == 0 {
				p.liveLanes--
				p.laneMu.Unlock()
				return
			}
			p.laneMu.Unlock()
		}
		timer.Reset(idle)
	}
}

func (p *Pool) Run(count int, fn func(int) error) error {
	return p.RunContext(context.Background(), count, fn)
}

func (p *Pool) RunContext(ctx context.Context, count int, fn func(int) error) error {
	if count < 0 || count > 128000 {
		return fmt.Errorf("invalid admission task count")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if count == 0 {
		return nil
	}
	if p == nil {
		for i := 0; i < count; i++ {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := fn(i); err != nil {
				return err
			}
		}
		return nil
	}
	queued := time.Now()
	select {
	case p.slots <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	n := 1
lease:
	for n < min(p.workers, count) {
		select {
		case p.slots <- struct{}{}:
			n++
		default:
			break lease
		}
	}
	p.mu.Lock()
	start := time.Now()
	if p.activeGroups == 0 {
		p.lastWall = start
	}
	p.activeGroups++
	p.mu.Unlock()
	type laneError struct {
		index int
		err   error
	}
	errs := make([]laneError, n)
	var next atomic.Int64
	next.Store(int64(n))
	var busy, wait, completed atomic.Int64
	runLane := func(first int) {
		defer func() { <-p.slots }()
		var laneWait, laneTasks int64
		laneStart := time.Now()
		for i := first; i < count && ctx.Err() == nil; i = int(next.Add(1)) - 1 {
			laneWait += time.Since(queued).Nanoseconds()
			if err := fn(i); err != nil && errs[first].err == nil {
				errs[first] = laneError{i, err}
			}
			laneTasks++
		}
		completed.Add(laneTasks)
		wait.Add(laneWait)
		busy.Add(time.Since(laneStart).Nanoseconds())
	}
	var wg sync.WaitGroup
	for i := 1; i < n; i++ {
		wg.Add(1)
		p.submitLane(func() { defer wg.Done(); runLane(i) })
	}
	runLane(0)
	wg.Wait()
	p.mu.Lock()
	finished := time.Now()
	p.activeGroups--
	m := &p.metrics
	m.PeakBatchWorkers = max(m.PeakBatchWorkers, n)
	m.Runs++
	m.Tasks += uint64(completed.Load())
	m.WallMS += float64(finished.Sub(p.lastWall)) / float64(time.Millisecond)
	p.lastWall = finished
	m.QueueWaitMS += float64(wait.Load()) / float64(time.Millisecond)
	m.BusyMS += float64(busy.Load()) / float64(time.Millisecond)
	if m.WallMS > 0 {
		m.TasksPerSecond = float64(m.Tasks) * 1000 / m.WallMS
		m.Utilization = m.BusyMS / (m.WallMS * float64(p.workers))
	}
	p.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	var first laneError
	for _, e := range errs {
		if e.err != nil && (first.err == nil || e.index < first.index) {
			first = e
		}
	}
	return first.err
}

func (p *Pool) Metrics() Metrics {
	if p == nil {
		return Metrics{Workers: 1}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.metrics
}
