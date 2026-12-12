package core

import (
	"bytes"

	"encoding/json"
	"errors"
	"slices"

	"github.com/UQOne/UMIQO/pkg/core/signing"
)

type GovernancePolicy struct {
	Keys           [][]byte `json:"keys"`
	Threshold      uint32   `json:"threshold"`
	MinDelayBlocks uint64   `json:"min_delay_blocks"`
}
type GovernanceSignature struct {
	PublicKey []byte `json:"public_key"`
	Signature []byte `json:"signature"`
}
type GovernanceAuthorization struct {
	Approvals []GovernanceSignature `json:"approvals"`
	KeyProofs []GovernanceSignature `json:"key_proofs,omitempty"`
}

func CloneValidatorTransition(t ValidatorSetTransition) ValidatorSetTransition {
	t.HybridGovernance = t.HybridGovernance.Copy()
	t.Changes = slices.Clone(t.Changes)
	for i := range t.Changes {
		t.Changes[i].ConsensusKey = bytes.Clone(t.Changes[i].ConsensusKey)
	}
	return t
}
func cloneGovernanceSignatures(in []GovernanceSignature) []GovernanceSignature {
	out := append([]GovernanceSignature(nil), in...)
	for i := range out {
		out[i].PublicKey = bytes.Clone(out[i].PublicKey)
		out[i].Signature = bytes.Clone(out[i].Signature)
	}
	return out
}

func (p GovernancePolicy) Validate() error {
	if len(p.Keys) < 3 || len(p.Keys) > 32 || int(p.Threshold) <= 2*len(p.Keys)/3 || int(p.Threshold) > len(p.Keys) || p.MinDelayBlocks == 0 {
		return errors.New("invalid governance threshold, size or delay")
	}
	if !signing.DistinctAuthorities(p.Keys) {
		return errors.New("governance key components must be independent")
	}
	for i, k := range p.Keys {
		if i > 0 && bytes.Compare(p.Keys[i-1], k) >= 0 {
			return errors.New("governance keys must be unique and sorted")
		}
	}
	return nil
}
func (p *GovernancePolicy) Copy() *GovernancePolicy {
	if p == nil {
		return nil
	}
	q := p.Clone()
	return &q
}

func (p GovernancePolicy) HybridRotationBlockBytes() int {
	const proofBytes = (signing.HybridSignatureSize+2)/3*4 + (signing.HybridPublicSize+2)/3*4 + 128
	return 4096 + (3+int(p.Threshold))*proofBytes
}
func (p GovernancePolicy) ValidateHybrid() error {
	if err := p.Validate(); err != nil {
		return err
	}
	for _, key := range p.Keys {
		if !signing.IsHybrid(key) {
			return errors.New("hybrid governance keys required")
		}
	}
	return nil
}
func (p GovernancePolicy) Clone() GovernancePolicy {
	out := p
	out.Keys = make([][]byte, len(p.Keys))
	for i, k := range p.Keys {
		out.Keys[i] = bytes.Clone(k)
	}
	return out
}

func transitionSuite(t ValidatorSetTransition) []byte {
	for _, c := range t.Changes {
		if signing.UsesSHA3(c.ConsensusKey) {
			return c.ConsensusKey
		}
	}
	if t.HybridGovernance != nil {
		for _, k := range t.HybridGovernance.Keys {
			if signing.UsesSHA3(k) {
				return k
			}
		}
	}
	return nil
}
func GovernanceDigest(chain Hash, transition ValidatorSetTransition) Hash {
	raw, _ := json.Marshal(transition)
	pre := append([]byte("UMIQO_GOVERNANCE_V1\x00"), chain[:]...)
	return signing.SumFor(transitionSuite(transition), append(pre, raw...))
}
func GovernancePossessionDigest(chain Hash, transition ValidatorSetTransition) Hash {
	d := GovernanceDigest(chain, transition)
	return signing.SumFor(transitionSuite(transition), append([]byte("UMIQO_VALIDATOR_POSSESSION_V1\x00"), d[:]...))
}
func VerifyGovernance(p GovernancePolicy, chain Hash, tr ValidatorSetTransition, auth *GovernanceAuthorization) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if chain == (Hash{}) || auth == nil || len(auth.Approvals) < int(p.Threshold) || len(auth.Approvals) > len(p.Keys) || (len(tr.Changes) == 0 && tr.HybridGovernance == nil) || len(tr.Changes) > 128 {
		return errors.New("missing or oversized governance authorization")
	}
	d := GovernanceDigest(chain, tr)
	allowed := map[string]bool{}
	for _, k := range p.Keys {
		allowed[string(k)] = true
	}
	for i, a := range auth.Approvals {
		if !allowed[string(a.PublicKey)] || (i > 0 && bytes.Compare(auth.Approvals[i-1].PublicKey, a.PublicKey) >= 0) || !signing.Verify(a.PublicKey, d[:], a.Signature) {
			return errors.New("invalid, duplicate or unordered governance approval")
		}
	}
	required := map[string]bool{}
	if next := tr.HybridGovernance; next != nil {
		if err := next.ValidateHybrid(); err != nil {
			return err
		}
		for _, k := range next.Keys {
			required[string(k)] = true
		}
	}
	for i, c := range tr.Changes {
		if c.ValidatorID == "" || (i > 0 && tr.Changes[i-1].ValidatorID >= c.ValidatorID) {
			return errors.New("changes must have unique sorted IDs")
		}
		switch c.Type {
		case ValidatorAdd, ValidatorRotateKey:
			if !signing.DistinctAuthorities(append(slices.Clone(p.Keys), c.ConsensusKey)) {
				return errors.New("governance keys cannot be consensus keys")
			}
			if !signing.ValidAuthority(c.ConsensusKey) || required[string(c.ConsensusKey)] {
				return errors.New("invalid or duplicate new consensus key")
			}
			required[string(c.ConsensusKey)] = true
			if c.Type == ValidatorAdd && c.VotingWeight == 0 {
				return errors.New("zero added weight")
			}
			if c.Type == ValidatorRotateKey && c.VotingWeight != 0 {
				return errors.New("rotation cannot change weight")
			}
		case ValidatorRemove:
			if len(c.ConsensusKey) != 0 || c.VotingWeight != 0 {
				return errors.New("unexpected removal fields")
			}
		case ValidatorUpdateWeight:
			if len(c.ConsensusKey) != 0 || c.VotingWeight == 0 {
				return errors.New("invalid weight update")
			}
		default:
			return errors.New("unknown validator change")
		}
	}
	if len(auth.KeyProofs) != len(required) {
		return errors.New("new consensus keys require proof of possession")
	}
	pop := GovernancePossessionDigest(chain, tr)
	for i, a := range auth.KeyProofs {
		if !required[string(a.PublicKey)] || (i > 0 && bytes.Compare(auth.KeyProofs[i-1].PublicKey, a.PublicKey) >= 0) || !signing.Verify(a.PublicKey, pop[:], a.Signature) {
			return errors.New("invalid key possession proof")
		}
	}
	return nil
}
