package block

import (
	"bytes"
	"errors"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/privacy/shielded"
	"github.com/UQOne/UMIQO/pkg/state"
)

func checkSignatureMode(st *state.Store, tx core.Transaction, mode state.SignatureMode) error {
	signer, owner := tx.Sender, tx.SenderAccountID
	if tx.Kind == core.TxShielded {
		if shielded.IsBridgeTransaction(tx) {
			return nil
		}
		o, err := shielded.OperationFromTransaction(tx)
		if err != nil {
			return err
		}
		if o.Disclosure != nil {
			id := o.Disclosure.SenderKey[:]
			account, err := core.UserAccountID(id)
			if err != nil {
				return err
			}
			return checkBoundSigner(tx, id, st.AccountSigner(account.Binary()), mode)
		}
		if o.Statement.ValueIn == 0 {
			return nil
		}
		signer, owner = o.ShieldKey, o.PublicAccount
	}
	return checkBoundSigner(tx, signer, st.AccountSigner(owner), mode)
}

func checkBoundSigner(tx core.Transaction, signer, enrolled []byte, mode state.SignatureMode) error {
	hybrid := signing.IsHybrid(signer)
	if mode == state.HybridSignatures && !hybrid {
		return errors.New("hybrid authorization required for public spending")
	}
	if mode == state.ClassicalSignatures && hybrid {
		return errors.New("hybrid authorization not active in this epoch")
	}
	if tx.IsAccountEnrollment() {
		if mode != state.MixedSignatures || !signing.IsMigratedAccount(signer) || len(enrolled) != 0 || len(tx.Public.Args) != 0 || tx.Protocol != nil || tx.ExecutionID != nil || tx.Fee != 0 || tx.MaxExecutionUnits != core.AccountEnrollmentUnits {
			return errors.New("invalid account enrollment or migration window closed")
		}
		return nil
	}
	if len(enrolled) != 0 || signing.IsMigratedAccount(signer) {
		if !bytes.Equal(enrolled, signer) {
			return errors.New("account requires its enrolled hybrid signing key")
		}
	}
	return nil
}

func (e *Engine) AccountSigner(owner []byte) []byte {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state.AccountSigner(owner)
}
func (e *Engine) SignatureMode() state.SignatureMode {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.state.SignatureMode()
}

func (e *Engine) acceptsNative(tx core.Transaction) bool {
	if !e.unified.Load() {
		return true
	}
	return e.direct.Load() && tx.Transfer != nil && len(tx.Transfer.Recipient) == core.AccountIDSize && tx.Transfer.Recipient[0] == byte(core.AccountUser) &&
		signing.IsHybrid(tx.Sender) && signing.ValidAuthority(tx.Sender) && tx.Nonce != ^uint64(0)
}
func (e *Engine) CheckSignaturePolicy(tx core.Transaction) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if tx.Kind == core.TxTransfer && !e.acceptsNative(tx) {
		return ErrUnifiedTransfer
	}
	return checkSignatureMode(e.state, tx, e.state.SignatureMode())
}

func (e *Engine) TransferPolicyErrors(txs []core.Transaction) []error {
	if e.unified.Load() && !e.direct.Load() {
		errs := make([]error, len(txs))
		for i := range errs {
			errs[i] = ErrUnifiedTransfer
		}
		return errs
	}
	mode, bindings := e.state.TransferSigningPolicy(txs)
	var errs []error
	for i, tx := range txs {
		if !e.acceptsNative(tx) {
			if errs == nil {
				errs = make([]error, len(txs))
			}
			errs[i] = ErrUnifiedTransfer
			continue
		}
		var enrolled []byte
		if bindings != nil {
			enrolled = bindings[i]
		}
		if err := checkBoundSigner(tx, tx.Sender, enrolled, mode); err != nil {
			if errs == nil {
				errs = make([]error, len(txs))
			}
			errs[i] = err
		}
	}
	return errs
}

func (e *Engine) TransactionFormats() []string {
	switch e.SignatureMode() {
	case state.HybridSignatures:
		return []string{"tx/v4"}
	case state.MixedSignatures:
		return []string{"tx/v3", "tx/v4"}
	default:
		return []string{"tx/v3"}
	}
}
