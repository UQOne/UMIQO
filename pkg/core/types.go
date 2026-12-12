package core

import (
	"encoding/json"
	"errors"
	"strconv"
)

type TxKind uint8

const (
	TxPublic TxKind = iota + 1
	TxPrivate
	TxTransfer
	TxProtocol
	TxShielded
)

type ValidatorChangeType string

const (
	ValidatorAdd          ValidatorChangeType = "ADD_VALIDATOR"
	ValidatorRemove       ValidatorChangeType = "REMOVE_VALIDATOR"
	ValidatorUpdateWeight ValidatorChangeType = "UPDATE_WEIGHT"
	ValidatorRotateKey    ValidatorChangeType = "ROTATE_CONSENSUS_KEY"
)

type ProtocolValidator struct {
	ValidatorID  string `json:"validator_id"`
	ConsensusKey []byte `json:"consensus_key"`
	VotingWeight uint64 `json:"voting_weight"`
}

type ValidatorChange struct {
	Type         ValidatorChangeType `json:"type"`
	ValidatorID  string              `json:"validator_id"`
	ConsensusKey []byte              `json:"consensus_key,omitempty"`
	VotingWeight uint64              `json:"voting_weight,omitempty"`
}

type ValidatorSetTransition struct {
	HybridGovernance     *GovernancePolicy `json:"hybrid_governance,omitempty"`
	NetworkID            string            `json:"network_id"`
	TransitionID         Hash              `json:"transition_id"`
	BaseValidatorSetHash Hash              `json:"base_validator_set_hash"`
	TargetEpoch          uint64            `json:"target_epoch"`
	Changes              []ValidatorChange `json:"changes"`
}

type ProtocolTransaction struct {
	Authorization *GovernanceAuthorization `json:"authorization,omitempty"`
	Type          string                   `json:"type"`
	ValidatorSet  *ValidatorSetTransition  `json:"validator_set,omitempty"`
}

const (
	NativeAssetUMIQ = "UMIQ"
	NanoUMIQPerUMIQ = uint64(1_000_000_000)
)

const AccountEnrollmentContract = "umiqo.auth"
const AccountEnrollmentMethod = "enroll_hybrid"
const AccountEnrollmentUnits = 1000

func (tx Transaction) IsAccountEnrollment() bool {
	return tx.Kind == TxPublic && tx.FormatVersion == 4 && tx.Public != nil && tx.Public.Contract == AccountEnrollmentContract && tx.Public.Method == AccountEnrollmentMethod
}

type PublicCall struct {
	Contract string  `json:"contract"`
	Method   string  `json:"method"`
	Args     []int64 `json:"args,omitempty"`
}

type PrivateEnvelope struct {
	Ciphertext []byte `json:"ciphertext"`
	Commitment Hash   `json:"commitment"`
	Nullifiers []Hash `json:"nullifiers,omitempty"`
	Proof      []byte `json:"proof,omitempty"`
}

type NativeTransfer struct {
	Recipient []byte `json:"recipient"`
	Amount    uint64 `json:"amount"`
}

func (transfer NativeTransfer) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Recipient []byte `json:"recipient"`
		Amount    string `json:"amount"`
	}{Recipient: transfer.Recipient, Amount: strconv.FormatUint(transfer.Amount, 10)})
}

func (transfer *NativeTransfer) UnmarshalJSON(raw []byte) error {
	var wire struct {
		Recipient []byte          `json:"recipient"`
		Amount    json.RawMessage `json:"amount"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return err
	}
	var amountText string
	if err := json.Unmarshal(wire.Amount, &amountText); err != nil {
		amountText = string(wire.Amount)
	}
	amount, err := strconv.ParseUint(amountText, 10, 64)
	if err != nil {
		return errors.New("invalid native UMIQ amount")
	}
	transfer.Recipient, transfer.Amount = wire.Recipient, amount
	return nil
}
