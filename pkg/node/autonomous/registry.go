package autonomous

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

type TriggerKind string

const (
	BlockTrigger TriggerKind = "block"
	TimeTrigger  TriggerKind = "time"
	EventTrigger TriggerKind = "event"
)

type RetryPolicy struct {
	MaxAttempts   uint32 `json:"max_attempts"`
	BackoffBlocks uint64 `json:"backoff_blocks"`
}
type Task struct {
	ID                   string            `json:"id"`
	Contract             string            `json:"contract"`
	Method               string            `json:"method"`
	Args                 []int64           `json:"args,omitempty"`
	Trigger              TriggerKind       `json:"trigger"`
	AtHeight             uint64            `json:"at_height,omitempty"`
	AtTime               time.Time         `json:"at_time,omitempty"`
	Event                string            `json:"event,omitempty"`
	ExecutionBudget      uint64            `json:"execution_budget"`
	RemainingBudget      uint64            `json:"remaining_budget"`
	Retry                RetryPolicy       `json:"retry"`
	Attempts             uint32            `json:"attempts"`
	NextHeight           uint64            `json:"next_height,omitempty"`
	Enabled              bool              `json:"enabled"`
	Pending              *PendingExecution `json:"pending,omitempty"`
	CompletedExecutionID *core.Hash        `json:"completed_execution_id,omitempty"`
}
type PendingExecution struct {
	TriggerID       string           `json:"trigger_id"`
	ExecutionID     core.Hash        `json:"execution_id"`
	Transaction     core.Transaction `json:"transaction"`
	ClaimedAtHeight uint64           `json:"claimed_at_height"`
}
type TriggerContext struct {
	Height uint64
	Time   time.Time
	Events map[string]struct{}
}
type Registry struct {
	mu    sync.Mutex
	tasks map[string]Task
	path  string
}

func NewRegistry() *Registry { return &Registry{tasks: map[string]Task{}} }
func OpenRegistry(path string) (*Registry, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	r := &Registry{tasks: map[string]Task{}, path: abs}
	raw, err := os.ReadFile(abs)
	if err == nil {
		if err = json.Unmarshal(raw, &r.tasks); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return r, nil
}
func (r *Registry) Register(task Task) error {
	if task.ID == "" || task.Contract == "" || task.Method == "" {
		return errors.New("task ID, contract and method are required")
	}
	if task.ExecutionBudget == 0 {
		return errors.New("execution budget must be positive")
	}
	switch task.Trigger {
	case BlockTrigger:
		if task.AtHeight == 0 {
			return errors.New("block trigger height is required")
		}
	case TimeTrigger:
		if task.AtTime.IsZero() {
			return errors.New("time trigger time is required")
		}
	case EventTrigger:
		if task.Event == "" {
			return errors.New("event trigger name is required")
		}
	default:
		return errors.New("unknown trigger")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.tasks[task.ID]; ok {
		return errors.New("task already registered")
	}
	task.RemainingBudget = task.ExecutionBudget
	task.Enabled = true
	r.tasks[task.ID] = task
	if err := r.persist(); err != nil {
		delete(r.tasks, task.ID)
		return err
	}
	return nil
}
func (r *Registry) Due(ctx TriggerContext) []Task {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []Task{}
	for _, task := range r.tasks {
		if !task.Enabled || task.RemainingBudget == 0 || ctx.Height < task.NextHeight {
			continue
		}
		due := task.Trigger == BlockTrigger && ctx.Height >= task.AtHeight || task.Trigger == TimeTrigger && !ctx.Time.Before(task.AtTime)
		if task.Trigger == EventTrigger {
			_, due = ctx.Events[task.Event]
		}
		if due {
			out = append(out, task)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
func (r *Registry) Record(id string, height, used uint64, success bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	task, ok := r.tasks[id]
	if !ok {
		return errors.New("task not found")
	}
	if used > task.RemainingBudget {
		task.RemainingBudget = 0
	} else {
		task.RemainingBudget -= used
	}
	if success {
		task.Enabled = false
	} else {
		task.Attempts++
		if task.Attempts >= task.Retry.MaxAttempts || task.RemainingBudget == 0 {
			task.Enabled = false
		} else {
			task.NextHeight = height + task.Retry.BackoffBlocks
		}
	}
	previous := r.tasks[id]
	r.tasks[id] = task
	if err := r.persist(); err != nil {
		r.tasks[id] = previous
		return err
	}
	return nil
}

func (r *Registry) Claim(id string, pending PendingExecution) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	task, ok := r.tasks[id]
	if !ok {
		return errors.New("task not found")
	}
	if !task.Enabled {
		return errors.New("task is disabled")
	}
	if task.Pending != nil {
		if task.Pending.ExecutionID == pending.ExecutionID && task.Pending.Transaction.ID() == pending.Transaction.ID() {
			return nil
		}
		return errors.New("task already has a different pending execution")
	}
	previous := task
	task.Pending = &pending
	task.Attempts++
	r.tasks[id] = task
	if err := r.persist(); err != nil {
		r.tasks[id] = previous
		return err
	}
	return nil
}

func (r *Registry) Finalize(id string, executionID core.Hash, used uint64) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	task, ok := r.tasks[id]
	if !ok {
		return errors.New("task not found")
	}
	if task.CompletedExecutionID != nil {
		if *task.CompletedExecutionID == executionID {
			return nil
		}
		return errors.New("task finalized with a different execution ID")
	}
	if task.Pending == nil || task.Pending.ExecutionID != executionID {
		return errors.New("execution is not pending")
	}
	previous := task
	if used > task.RemainingBudget {
		task.RemainingBudget = 0
	} else {
		task.RemainingBudget -= used
	}
	task.Enabled = false
	task.Pending = nil
	task.CompletedExecutionID = &executionID
	r.tasks[id] = task
	if err := r.persist(); err != nil {
		r.tasks[id] = previous
		return err
	}
	return nil
}

func (r *Registry) persist() error {
	if r.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(r.path), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(r.tasks)
	if err != nil {
		return err
	}
	tmp := r.path + ".tmp"
	if err = os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, r.path)
}
func ExecutionID(contractID, taskID, triggerID string) core.Hash {
	h := sha256.New()
	for _, field := range []string{"umiqo-autonomous-execution-v1", contractID, taskID, triggerID} {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(field)))
		_, _ = h.Write(size[:])
		_, _ = h.Write([]byte(field))
	}
	var out core.Hash
	copy(out[:], h.Sum(nil))
	return out
}
func (r *Registry) Task(id string) (Task, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	task, ok := r.tasks[id]
	return task, ok
}
func (r *Registry) All() []Task {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Task, 0, len(r.tasks))
	for _, task := range r.tasks {
		out = append(out, task)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

type ExecutionClaim struct {
	TaskID        string    `json:"task_id"`
	Height        uint64    `json:"height"`
	TransactionID core.Hash `json:"transaction_id"`
	Executor      []byte    `json:"executor"`
	Signature     []byte    `json:"signature"`
}

func (c ExecutionClaim) bytes() []byte {
	raw := make([]byte, 8+32+len(c.TaskID))
	copy(raw, []byte(c.TaskID))
	binary.BigEndian.PutUint64(raw[len(c.TaskID):], c.Height)
	copy(raw[len(c.TaskID)+8:], c.TransactionID[:])
	return raw
}
func (c *ExecutionClaim) Sign(key signing.PrivateKey) error {
	c.Executor = append([]byte(nil), signing.Public(key)...)
	var err error
	c.Signature, err = signing.Sign(key, c.bytes())
	return err
}
func (c ExecutionClaim) Verify(committee []consensus.ValidatorRecord) error {
	if !signing.Verify(c.Executor, c.bytes(), c.Signature) {
		return errors.New("invalid execution claim signature")
	}
	for _, v := range committee {
		if v.Active && string(v.ID) == string(c.Executor) {
			return nil
		}
	}
	return errors.New("executor is not in APoS committee")
}
