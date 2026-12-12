package shielded

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/staking"
)

const BridgeUpgradeVersionLegacy = "umiqo-staking-execution-upgrade/v1"
const BridgeUpgradeVersionCodes = "umiqo-staking-execution-upgrade/v2"
const BridgeUpgradeVersion = "umiqo-staking-execution-upgrade/v4"
const BridgeMaxFutureSeconds = int64(30)

type BridgeUpgrade struct {
	Version                 string `json:"version"`
	Mode                    string `json:"mode"`
	ChainContext            string `json:"chain_context"`
	ActivationHeight        uint64 `json:"activation_height"`
	PrivacyUpgradeHash      string `json:"privacy_upgrade_hash"`
	Circuit                 string `json:"circuit"`
	VerifierKeyHash         string `json:"verifier_key_hash"`
	ProvingKeyHash          string `json:"proving_key_hash"`
	ExecutionUnits          uint64 `json:"execution_units"`
	DepositFeeBPS           uint64 `json:"deposit_fee_bps"`
	MaxSupplyNano           uint64 `json:"max_supply_nano,string"`
	MaxActivePools          uint64 `json:"max_active_pools"`
	PreviousVersion         string `json:"previous_version,omitempty"`
	PersonalAddressesHeight uint64 `json:"personal_addresses_height,omitempty"`
	FiveTierHeight          uint64 `json:"five_tier_height,omitempty"`
}

func (u BridgeUpgrade) FiveTiersAt(height uint64) bool {
	return u.FiveTierHeight != 0 && height >= u.FiveTierHeight
}

func (u BridgeUpgrade) RuleHeight() uint64 {
	if u.FiveTierHeight != 0 {
		return u.FiveTierHeight
	}
	if u.PersonalAddressesHeight != 0 {
		return u.PersonalAddressesHeight
	}
	return u.ActivationHeight
}
func (u BridgeUpgrade) VersionAt(height uint64) string {
	if u.PersonalAddressesHeight != 0 && height < u.PersonalAddressesHeight {
		return u.PreviousVersion
	}
	return u.Version
}
func (u BridgeUpgrade) PreviousPin() core.Hash {
	if u.FiveTierHeight != 0 {
		u.FiveTierHeight = 0
		return u.Hash()
	}
	if u.Version != BridgeUpgradeVersion || u.PersonalAddressesHeight == 0 {
		return core.Hash{}
	}
	u.Version, u.PreviousVersion = u.PreviousVersion, ""
	u.PersonalAddressesHeight = 0
	return u.Hash()
}
func (u BridgeUpgrade) Validate(chain, privacyHash core.Hash, privacyActivation uint64) error {
	if u.Version != BridgeUpgradeVersion && u.Version != BridgeUpgradeVersionCodes && u.Version != BridgeUpgradeVersionLegacy {
		return errors.New("unsupported staking execution version")
	}
	if (u.PersonalAddressesHeight == 0 && u.PreviousVersion != "") || (u.PersonalAddressesHeight != 0 && (u.Version != BridgeUpgradeVersion || u.PersonalAddressesHeight <= u.ActivationHeight || (u.PreviousVersion != BridgeUpgradeVersionLegacy && u.PreviousVersion != BridgeUpgradeVersionCodes))) {
		return errors.New("invalid personal address activation height")
	}
	if u.FiveTierHeight != 0 && (u.Version != BridgeUpgradeVersion || u.PersonalAddressesHeight != 0 || u.FiveTierHeight <= u.ActivationHeight) {
		return errors.New("invalid five-tier staking successor")
	}
	if u.Mode != "experimental-devnet" || chain == (core.Hash{}) || u.ChainContext != chain.String() || privacyHash == (core.Hash{}) || u.PrivacyUpgradeHash != privacyHash.String() || u.ActivationHeight == 0 || u.ActivationHeight < privacyActivation || u.Circuit != BridgeCircuitVersion || u.ExecutionUnits != 100000 || u.DepositFeeBPS != staking.DepositFeeBPS || u.MaxSupplyNano != staking.MaxSupply || u.MaxActivePools != staking.MaxActivePools {
		return errors.New("invalid staking execution upgrade")
	}
	for _, encoded := range []string{u.VerifierKeyHash, u.ProvingKeyHash} {
		pin, e := core.ParseHash(encoded)
		if e != nil || pin == (core.Hash{}) || pin.String() != encoded {
			return errors.New("canonical staking parameter pin required")
		}
	}
	return nil
}
func (u BridgeUpgrade) Hash() core.Hash {
	raw, _ := json.Marshal(u)
	return sha256.Sum256(append([]byte("UMIQO_STAKING_EXECUTION_UPGRADE_V1\x00"), raw...))
}
func LoadBridgeUpgrade(raw []byte, pin, chain, privacyHash core.Hash, privacyActivation uint64) (BridgeUpgrade, error) {
	var u BridgeUpgrade
	if len(raw) == 0 || len(raw) > 4096 || pin == (core.Hash{}) {
		return u, errors.New("bounded pinned staking upgrade required")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return u, errors.New("staking upgrade must be object")
	}
	seen := map[string]bool{}
	for d.More() {
		tok, e = d.Token()
		if e != nil {
			return u, e
		}
		key, ok := tok.(string)
		if !ok || seen[key] {
			return u, errors.New("duplicate staking upgrade key")
		}
		seen[key] = true
		var value json.RawMessage
		if e = d.Decode(&value); e != nil {
			return u, e
		}
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e = d.Decode(&u); e != nil {
		return BridgeUpgrade{}, e
	}
	var trailing any
	if d.Decode(&trailing) != io.EOF {
		return BridgeUpgrade{}, errors.New("trailing staking upgrade data")
	}
	if e = u.Validate(chain, privacyHash, privacyActivation); e != nil {
		return BridgeUpgrade{}, e
	}
	if u.Hash() != pin {
		return BridgeUpgrade{}, errors.New("staking upgrade pin mismatch")
	}
	return u, nil
}
func (v *Verifier) ConfigureBridge(raw []byte, pin [32]byte, activation uint64) error {
	if v == nil || v.bridge != nil {
		return errors.New("bridge verifier already configured")
	}
	b, e := LoadBridgeVerifier(raw, pin, v.context, activation)
	if e != nil {
		return e
	}
	v.bridge = b
	return nil
}
