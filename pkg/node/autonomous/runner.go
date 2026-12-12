package autonomous

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

type Chain interface {
	FinalizedHeight() uint64
	FinalizedTransaction(core.Hash) bool
	Nonce([]byte) uint64
	Submit(context.Context, core.Transaction) error
}

type Runner struct {
	Registry *Registry
	Chain    Chain
	Key      signing.PrivateKey
	Clock    func() time.Time
}

func (r Runner) Tick(ctx context.Context, events map[string]struct{}) error {
	if r.Registry == nil || r.Chain == nil || !signing.ValidKey(r.Key) {
		return errors.New("autonomous runner is not fully configured")
	}
	now := time.Now().UTC()
	if r.Clock != nil {
		now = r.Clock().UTC()
	}
	height := r.Chain.FinalizedHeight()
	for _, task := range r.Registry.All() {
		if task.Pending == nil {
			continue
		}
		pending := task.Pending
		if r.Chain.FinalizedTransaction(pending.Transaction.ID()) {
			if err := r.Registry.Finalize(task.ID, pending.ExecutionID, 1); err != nil {
				return err
			}
			continue
		}
		return r.Chain.Submit(ctx, pending.Transaction)
	}
	due := r.Registry.Due(TriggerContext{Height: height, Time: now, Events: events})
	if len(due) == 0 {
		return nil
	}
	task := due[0]
	triggerID := triggerID(task, height)
	executionID := ExecutionID(task.Contract, task.ID, triggerID)
	tx := core.Transaction{
		Kind:        core.TxPublic,
		Nonce:       r.Chain.Nonce(signing.Public(r.Key)),
		Fee:         1,
		Public:      &core.PublicCall{Contract: task.Contract, Method: task.Method, Args: append([]int64(nil), task.Args...)},
		ExecutionID: &executionID,
	}
	if preparer, ok := r.Chain.(interface{ PrepareTransaction(*core.Transaction) }); ok {
		preparer.PrepareTransaction(&tx)
	}
	if err := tx.Sign(r.Key); err != nil {
		return err
	}
	pending := PendingExecution{TriggerID: triggerID, ExecutionID: executionID, Transaction: tx, ClaimedAtHeight: height}
	if err := r.Registry.Claim(task.ID, pending); err != nil {
		return err
	}
	return r.Chain.Submit(ctx, tx)
}

func triggerID(task Task, height uint64) string {
	switch task.Trigger {
	case BlockTrigger:
		return fmt.Sprintf("block:%d", task.AtHeight)
	case TimeTrigger:
		return fmt.Sprintf("time:%d", task.AtTime.UTC().UnixNano())
	case EventTrigger:
		return fmt.Sprintf("event:%s:%d", task.Event, height)
	default:
		return "unknown"
	}
}
