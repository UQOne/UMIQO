package genesis

import (
	"encoding/hex"
	"errors"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/staking"
	"github.com/UQOne/UMIQO/pkg/state"
)

type ConsensusConfig struct {
	HybridSignatures bool                     `json:"hybrid_signatures,omitempty"`
	Version          uint32                   `json:"version"`
	EpochLength      uint64                   `json:"epoch_length"`
	Validators       []core.ProtocolValidator `json:"validators"`
	Governance       core.GovernancePolicy    `json:"governance"`
	ContractHash     string                   `json:"contract_sha256"`
	Privacy          *PrivacyPolicy           `json:"privacy,omitempty"`
	Staking          *staking.Policy          `json:"staking_factory,omitempty"`
}

type PrivacyPolicy struct {
	Circuit            string `json:"circuit"`
	VerifierKeyHash    string `json:"verifier_key_hash"`
	ProvingKeyHash     string `json:"proving_key_hash"`
	ActivationHeight   uint64 `json:"activation_height"`
	ExecutionUnits     uint64 `json:"execution_units"`
	AnchorWindowBlocks uint64 `json:"anchor_window_blocks,omitempty"`
	AnchorWindow       uint64 `json:"anchor_window"`
}

func (c ConsensusConfig) SignaturePolicy() *core.GovernancePolicy {
	if c.HybridSignatures {
		return &c.Governance
	}
	return nil
}
func (c ConsensusConfig) Validate() error {
	if c.Staking != nil {
		if err := c.Staking.Validate(); err != nil {
			return err
		}
	}
	if c.Version != 2 || c.EpochLength < 2 || c.EpochLength > 1_000_000 || c.Governance.MinDelayBlocks >= c.EpochLength || len(c.Validators) == 0 || len(c.Validators) > 1024 {
		return errors.New("unsupported genesis consensus configuration")
	}
	if err := c.Governance.Validate(); err != nil {
		return err
	}
	if !canonicalHash(c.ContractHash) {
		return errors.New("genesis requires canonical contract hash")
	}
	authorities := append([][]byte(nil), c.Governance.Keys...)
	for i, v := range c.Validators {
		if !signing.ValidAuthority(v.ConsensusKey) || v.ValidatorID != hex.EncodeToString(v.ConsensusKey) || (i > 0 && c.Validators[i-1].ValidatorID >= v.ValidatorID) {
			return errors.New("genesis validators must have canonical sorted key IDs")
		}
		authorities = append(authorities, v.ConsensusKey)
	}
	if !signing.DistinctAuthorities(authorities) {
		return errors.New("genesis signing authorities must use independent keys")
	}
	copyVals := append([]core.ProtocolValidator(nil), c.Validators...)
	if err := state.New().InitializeSignatureEpoch(c.EpochLength, copyVals, c.SignaturePolicy()); err != nil {
		return err
	}
	if p := c.Privacy; p != nil {
		if p.Circuit == "" || !canonicalHash(p.VerifierKeyHash) || !canonicalHash(p.ProvingKeyHash) || p.ActivationHeight == 0 || p.ExecutionUnits == 0 || p.AnchorWindow > 128 || p.AnchorWindowBlocks > 4096 || (p.AnchorWindowBlocks != 0 && p.AnchorWindow != 0) {
			return errors.New("invalid genesis privacy policy")
		}
	}
	return nil
}
func canonicalHash(s string) bool {
	h, e := core.ParseHash(s)
	return e == nil && h != (core.Hash{}) && h.String() == s
}
func (d Document) ValidatePin(pin string) error {
	if err := d.Validate(); err != nil {
		return err
	}
	if !canonicalHash(pin) || pin != d.GenesisHash {
		return errors.New("genesis does not match independently trusted pin")
	}
	return nil
}
func (d Document) EpochLength() uint64 {
	if d.Consensus != nil {
		return d.Consensus.EpochLength
	}
	return 100
}
