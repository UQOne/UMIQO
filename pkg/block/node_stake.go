package block

import "github.com/UQOne/UMIQO/pkg/core"

func (e *Engine) NodeAccess(creator string, public []byte) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state.NodeAccess(creator, public)
}
func (e *Engine) WalletNodeStake(owner core.AccountID) (uint64, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state.WalletNodeStake(owner)
}
