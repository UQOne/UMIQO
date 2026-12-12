package core

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"

	"github.com/UQOne/UMIQO/pkg/core/signing"
)

func (tx Transaction) Verify() error {
	return tx.verifyWithID(nil)
}

func (tx Transaction) VerifyAndID() (Hash, error) {
	var id Hash
	err := tx.verifyWithID(&id)
	return id, err
}

func (tx Transaction) verifyWithID(result *Hash) error {
	if !ValidChainContext(tx.ChainContext) {
		return ErrChainContext
	}
	if id, ok := tx.checkedID(); ok {
		transactionSignatures.hits.Add(1)
		if result != nil {
			*result = id
		}
		return nil
	}
	if tx.Kind == TxShielded {
		if err := tx.verifyShieldedShape(); err != nil {
			return err
		}
		if result != nil {
			*result = tx.idFromDigest(tx.shieldedDigest())
		}
		return nil
	}
	if tx.Shielded != nil {
		return errors.New("privacy payload forbidden in tx/v3")
	}
	if (tx.FormatVersion != 3 || len(tx.Sender) != ed25519.PublicKeySize) && (tx.FormatVersion != 4 || !signing.IsHybrid(tx.Sender)) {
		return errors.New("unsupported transaction format or sender scheme")
	}
	if tx.ValidUntilHeight == 0 || tx.MaxExecutionUnits == 0 {
		return errors.New("missing chain context, validity height, or resource limit")
	}
	if !signing.ValidShape(tx.Sender, tx.Signature) {
		return errors.New("invalid sender or signature")
	}
	account, err := UserAccountID(tx.Sender)
	if err != nil || string(tx.SenderAccountID) != string(account.Binary()) {
		return errors.New("sender account ID does not match authentication key")
	}
	switch tx.Kind {
	case TxPublic:
		if tx.Public == nil || tx.Private != nil || tx.Transfer != nil || tx.Public.Contract == "" || tx.Public.Method == "" {
			return errors.New("invalid public transaction")
		}
	case TxPrivate:
		if tx.Private == nil || tx.Public != nil || tx.Transfer != nil || len(tx.Private.Ciphertext) == 0 {
			return errors.New("invalid private transaction")
		}
		if sha256.Sum256(tx.Private.Ciphertext) != tx.Private.Commitment {
			return errors.New("private commitment mismatch")
		}
	case TxTransfer:
		if tx.Transfer == nil || tx.Public != nil || tx.Private != nil || tx.Transfer.Amount == 0 {
			return errors.New("invalid native UMIQ transfer")
		}
		if err := ValidateTransferRecipient(tx.Transfer.Recipient); err != nil {
			return errors.New("invalid native UMIQ recipient account ID")
		}
		if tx.Fee != 0 {
			return errors.New("native UMIQ transfer fees are not enabled")
		}
		if tx.MaxExecutionUnits != TransferUnits(tx.Transfer.Recipient) {
			return errors.New("invalid native UMIQ transfer resource limit")
		}
	case TxProtocol:
		if tx.Protocol == nil || tx.Protocol.Type != "VALIDATOR_SET_TRANSITION" || tx.Protocol.ValidatorSet == nil || tx.Public != nil || tx.Private != nil || tx.Transfer != nil || tx.Fee != 0 {
			return errors.New("invalid protocol transaction")
		}
		if tx.Protocol.ValidatorSet.NetworkID == "" || tx.Protocol.ValidatorSet.TransitionID == (Hash{}) || (len(tx.Protocol.ValidatorSet.Changes) == 0 && tx.Protocol.ValidatorSet.HybridGovernance == nil) {
			return errors.New("invalid validator set transition")
		}
	default:
		return errors.New("unknown transaction kind")
	}
	b, err := tx.signingBytes()
	if err != nil {
		return errors.New("invalid signature")
	}
	id, ok := transactionSignatures.verifySigned(&tx, b)
	if !ok {
		return errors.New("invalid signature")
	}
	if result != nil {
		*result = id
	}
	return nil
}

var ErrTransactionExpired = errors.New("transaction expired")

func ChainContextID(networkID string, genesisHash Hash) Hash {
	h := sha256.New()
	h.Write([]byte("UMIQO_CHAIN_CONTEXT_V1"))
	h.Write([]byte{0})
	h.Write([]byte(networkID))
	h.Write([]byte{0})
	h.Write(genesisHash[:])
	var out Hash
	copy(out[:], h.Sum(nil))
	return out
}

func (tx Transaction) VerifyForChain(expected Hash, height, maxTTL uint64, admission bool) error {
	if err := tx.CheckChainWindow(expected, height, maxTTL, admission); err != nil {
		return err
	}
	return tx.Verify()
}

func (tx Transaction) CheckChainWindow(expected Hash, height, maxTTL uint64, admission bool) error {
	if !ValidChainContext(expected) {
		return ErrChainContext
	}
	if tx.ChainContext != expected {
		return errors.New("transaction chain context mismatch")
	}
	if height > tx.ValidUntilHeight {
		return ErrTransactionExpired
	}
	if admission && tx.ValidUntilHeight-height > maxTTL {
		return errors.New("transaction TTL exceeds protocol maximum")
	}
	return nil
}
