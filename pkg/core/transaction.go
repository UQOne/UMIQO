package core

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"

	"github.com/UQOne/UMIQO/pkg/core/edverify"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

type Transaction struct {
	checked           *checkedTransfer
	FormatVersion     uint8                `json:"format_version"`
	ChainContext      Hash                 `json:"chain_context"`
	Kind              TxKind               `json:"kind"`
	Sender            []byte               `json:"sender"`
	SenderAccountID   []byte               `json:"sender_account_id"`
	Nonce             uint64               `json:"nonce"`
	Fee               uint64               `json:"fee"`
	ValidUntilHeight  uint64               `json:"valid_until_height"`
	MaxExecutionUnits uint64               `json:"max_execution_units"`
	Public            *PublicCall          `json:"public,omitempty"`
	Private           *PrivateEnvelope     `json:"private,omitempty"`
	Transfer          *NativeTransfer      `json:"transfer,omitempty"`
	Protocol          *ProtocolTransaction `json:"protocol,omitempty"`
	Signature         []byte               `json:"signature,omitempty"`
	ExecutionID       *Hash                `json:"execution_id,omitempty"`
	Shielded          *ShieldedPayload     `json:"shielded,omitempty"`
}

func (tx Transaction) signingBytes() ([]byte, error) {
	if tx.Kind == TxShielded {
		return tx.shieldedDigest(), nil
	}
	if body, ok := tx.unsignedTransfer(); ok {
		return tx.transferDigest(body)
	}
	digest, _, err := tx.unsignedDigest()
	return digest, err
}

func (tx Transaction) unsignedDigest() ([]byte, []byte, error) {
	tx.Signature = nil
	raw, err := json.Marshal(tx)
	if err != nil {
		return nil, nil, err
	}
	return tx.hashUnsignedJSON(raw), raw, nil
}

func (tx Transaction) hashUnsignedJSON(raw []byte) []byte {
	domain := "UMIQO_TX_V3"
	version := "tx/v3"
	if tx.Kind == TxProtocol {
		domain = "UMIQO_PROTOCOL_TX_V3"
	}
	if tx.FormatVersion == 4 {
		version = "tx/v4"
		domain = "UMIQO_TX_V4"
		if tx.Kind == TxProtocol {
			domain = "UMIQO_PROTOCOL_TX_V4"
		}
	}
	h := signing.DigestFor(tx.Sender)
	h.Write([]byte(domain + "\x00" + version + "\x00TRANSACTION\x00"))
	h.Write(tx.ChainContext[:])
	h.Write(raw)
	return h.Sum(nil)
}

func (tx Transaction) EdwardsCandidate() (edverify.Candidate, bool) {
	body, ok := tx.unsignedTransfer()
	if !ok {
		return edverify.Candidate{}, false
	}
	digest, err := tx.transferDigest(body)
	if err != nil {
		return edverify.Candidate{}, false
	}
	return signing.HybridEdwardsCandidate(tx.Sender, digest, tx.Signature)
}

func (tx Transaction) ID() Hash {
	if id, ok := tx.checkedID(); ok {
		return id
	}
	body, _ := tx.signingBytes()
	if slot := transactionSignatures.transferSlot(&tx, body); slot != nil {
		if id, ok := slot.Load().matches(&tx, body); ok {
			return id
		}
	}
	return tx.idFromDigest(body)
}

func (tx Transaction) idFromDigest(body []byte) Hash {
	if tx.Kind == TxShielded {
		return sha256.Sum256(append([]byte("UMIQO_PRIVACY_TX_ID_V1\x00"), body...))
	}
	domain := "UMIQO_TX_ID_V3\x00"
	if tx.FormatVersion == 4 {
		domain = "UMIQO_TX_ID_V4\x00"
	}
	h := signing.DigestFor(tx.Sender)
	h.Write([]byte(domain))
	h.Write(tx.ChainContext[:])
	h.Write(body)
	h.Write(tx.Sender)
	h.Write(tx.Signature)
	var id Hash
	h.Sum(id[:0])
	return id
}

var (
	ErrChainContext     = errors.New("explicit chain context derived from genesis is required")
	ErrLegacyNullifiers = errors.New("private messages cannot contain nullifiers")
	retiredContext      = sha256.Sum256([]byte("UMIQO_UNCONFIGURED_DEVELOPMENT_CONTEXT"))
)

func ValidChainContext(chain Hash) bool {
	return chain != (Hash{}) && chain != retiredContext
}

func (tx Transaction) CheckMessagePolicy() error {
	if tx.Private != nil && len(tx.Private.Nullifiers) != 0 {
		return ErrLegacyNullifiers
	}
	return nil
}

func (tx *Transaction) Sign(key signing.PrivateKey) error {
	tx.Signature = nil
	if !ValidChainContext(tx.ChainContext) {
		return ErrChainContext
	}
	if tx.Kind == TxShielded {
		return errors.New("privacy/v1 requires client proof and embedded shield authorization")
	}
	if !signing.ValidKey(key) {
		return errors.New("invalid private key")
	}
	tx.Sender = append([]byte(nil), signing.Public(key)...)
	tx.FormatVersion = 3
	if signing.IsHybrid(tx.Sender) {
		tx.FormatVersion = 4
	}
	if tx.ValidUntilHeight == 0 {
		tx.ValidUntilHeight = ^uint64(0) / 2
	}
	if tx.MaxExecutionUnits == 0 {
		if tx.Kind == TxTransfer && tx.Transfer != nil {
			tx.MaxExecutionUnits = TransferUnits(tx.Transfer.Recipient)
		} else {
			tx.MaxExecutionUnits = 100_000
		}
	}
	account, err := UserAccountID(tx.Sender)
	if err != nil {
		return err
	}
	tx.SenderAccountID = account.Binary()
	if tx.Kind == TxTransfer && tx.Transfer != nil && signing.ValidPublic(tx.Transfer.Recipient) {
		recipient, recipientErr := UserAccountID(tx.Transfer.Recipient)
		if recipientErr != nil {
			return recipientErr
		}
		tx.Transfer.Recipient = recipient.Binary()
	}
	b, err := tx.signingBytes()
	if err != nil {
		return err
	}
	tx.Signature, err = signing.Sign(key, b)
	return err
}

func GenerateKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}
