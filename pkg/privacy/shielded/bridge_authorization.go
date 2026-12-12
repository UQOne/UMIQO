package shielded

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

type BridgeAuthorization struct {
	Version          string                     `json:"version"`
	Genesis          core.Hash                  `json:"genesis"`
	Chain            core.Hash                  `json:"chain"`
	PrivacyUpgrade   core.Hash                  `json:"privacy_upgrade"`
	StakingUpgrade   core.Hash                  `json:"staking_upgrade"`
	ProposedHeight   uint64                     `json:"proposed_height"`
	ActivationHeight uint64                     `json:"activation_height"`
	Approvals        []core.GovernanceSignature `json:"approvals"`
}

func (a BridgeAuthorization) Digest() core.Hash {
	a.Approvals = nil
	raw, _ := json.Marshal(a)
	return sha256.Sum256(append([]byte("UMIQO_GOVERNED_STAKING_DEVNET_UPGRADE_V1\x00"), raw...))
}
func (a BridgeAuthorization) Validate(policy core.GovernancePolicy, genesis, chain core.Hash, privacy Upgrade, bridge BridgeUpgrade) error {
	if e := policy.Validate(); e != nil {
		return e
	}
	if a.Version != "umiqo-governed-staking-devnet/v1" || a.Genesis != genesis || genesis == (core.Hash{}) || a.Chain != chain || a.PrivacyUpgrade != privacy.Hash() || a.StakingUpgrade != bridge.Hash() || privacy.ActivationHeight != bridge.ActivationHeight || a.ActivationHeight != bridge.RuleHeight() || ((bridge.PersonalAddressesHeight != 0 || bridge.FiveTierHeight != 0) && a.ProposedHeight < bridge.ActivationHeight) || a.ActivationHeight <= a.ProposedHeight || a.ActivationHeight-a.ProposedHeight < policy.MinDelayBlocks || len(a.Approvals) < int(policy.Threshold) || len(a.Approvals) > len(policy.Keys) {
		return errors.New("invalid governed staking upgrade authorization")
	}
	if e := privacy.Validate(chain); e != nil {
		return e
	}
	if e := bridge.Validate(chain, privacy.Hash(), privacy.ActivationHeight); e != nil {
		return e
	}
	allowed := map[string]bool{}
	for _, key := range policy.Keys {
		allowed[string(key)] = true
	}
	digest := a.Digest()
	for i, s := range a.Approvals {
		if !allowed[string(s.PublicKey)] || (i > 0 && bytes.Compare(a.Approvals[i-1].PublicKey, s.PublicKey) >= 0) || !signing.Verify(s.PublicKey, digest[:], s.Signature) {
			return errors.New("invalid or duplicate staking upgrade approval")
		}
	}
	return nil
}
func CombinedUpgradeHash(privacy, bridge core.Hash) core.Hash {
	h := sha256.New()
	h.Write([]byte("UMIQO_PRIVACY_STAKING_UPGRADES_V1\x00"))
	h.Write(privacy[:])
	h.Write(bridge[:])
	var out core.Hash
	copy(out[:], h.Sum(nil))
	return out
}
