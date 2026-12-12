package block

import (
	"errors"

	"github.com/UQOne/UMIQO/pkg/compact"
	"github.com/UQOne/UMIQO/pkg/core"
)

type StateUpgrades struct {
	Chain        core.Hash
	Messages     uint64
	RootV2       uint64
	BinaryBlocks uint64
}

func (u StateUpgrades) StrictMessages(height uint64) bool {
	return u.Messages != 0 && height >= u.Messages
}
func (u StateUpgrades) Incremental(height uint64) bool { return u.RootV2 != 0 && height >= u.RootV2 }

func (u StateUpgrades) Validate(chain core.Hash) error {
	if u == (StateUpgrades{}) {
		return nil
	}
	if !core.ValidChainContext(chain) || u.Chain != chain || u.Messages == 0 || (u.BinaryBlocks != 0 && u.BinaryBlocks < u.Messages) || (u.RootV2 != 0 && u.RootV2 <= u.Messages) {
		return errors.New("invalid or foreign state upgrade schedule")
	}
	return nil
}

func (e *Engine) ConfigureStateUpgrades(u StateUpgrades) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := u.Validate(e.chainContext); err != nil {
		return err
	}
	if e.upgrades != (StateUpgrades{}) || len(e.artifacts) > 0 {
		return errors.New("state upgrade schedule is already in use")
	}
	e.upgrades = u
	return nil
}

func (u StateUpgrades) capacityVersion(height uint64) uint8 {
	if u.BinaryBlocks != 0 && height >= u.BinaryBlocks {
		return compact.Version
	}
	return 1
}

func (e *Engine) BinaryBlocksAt(height uint64) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.upgrades.capacityVersion(height) == compact.Version
}
