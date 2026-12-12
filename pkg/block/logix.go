package block

import (
	"errors"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/logix/apps"
	"github.com/UQOne/UMIQO/pkg/logix/uvm"
	"github.com/UQOne/UMIQO/pkg/state"
)

const sharedDevnetContext = "8d5fcb4c680094c041e4a728519fc49a6cbcc44fbe3ac1ac1ca4e9274e12d17b"
const sharedLogixActivation uint64 = 528393

func (e *Engine) ConfigureLogix(chain core.Hash, height, checkpoint uint64) error {
	if chain.String() == sharedDevnetContext {
		if height != 0 && height != sharedLogixActivation {
			return errors.New("unexpected shared Devnet Logix activation height")
		}
		height = sharedLogixActivation
	}
	if len(e.state.AppRecords()) != 0 && (height == 0 || checkpoint < height) {
		return errors.New("checkpoint requires the Logix upgrade")
	}
	if height != 0 {
		if _, ok := e.programs[apps.Registry]; ok {
			return errors.New("genesis program conflicts with Logix registry")
		}
	}
	e.logixHeight = height
	return nil
}
func (e *Engine) LogixHeight() uint64 { return e.logixHeight }
func (e *Engine) installLogix(s *state.Store, tx core.Transaction) (uvm.Receipt, error) {
	var result uvm.Receipt
	if tx.ExecutionID != nil {
		return result, errors.New("deployment must be an ordinary signed public call")
	}
	src, err := apps.Unpack(tx.Public.Args)
	if err != nil {
		return result, err
	}
	r, err := apps.NewRecord(tx.SenderAccountID, src)
	if err != nil {
		return result, err
	}
	if _, exists := e.programs[apps.ID(r.Address)]; exists {
		return result, errors.New("name conflicts with genesis")
	}
	units := uint64(1000 + 4*len(src))
	if units > tx.MaxExecutionUnits || units > e.vm.ExecutionUnitLimit {
		return result, errors.New("deployment exceeds execution limit")
	}
	if err := s.InstallApp(r); err != nil {
		return result, err
	}
	return uvm.Receipt{Contract: apps.ID(r.Address), Method: "deploy", Success: true, ExecutionUnits: units, ResourceLimit: tx.MaxExecutionUnits, Fee: "0"}, nil
}
