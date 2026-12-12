package shielded

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"

	"github.com/UQOne/UMIQO/pkg/core"
)

const UpgradeVersion = "umiqo-privacy-upgrade/v1"
const UpgradeVersionBlockAnchors = "umiqo-privacy-upgrade/v3"
const MaxAnchorWindowBlocks = uint64(4096)

const UpgradeVersionAnchors = "umiqo-privacy-upgrade/v2"

type Upgrade struct {
	Version            string `json:"version"`
	Mode               string `json:"mode"`
	ChainContext       string `json:"chain_context"`
	ActivationHeight   uint64 `json:"activation_height"`
	Circuit            string `json:"circuit"`
	VerifierKeyHash    string `json:"verifier_key_hash"`
	ProvingKeyHash     string `json:"proving_key_hash"`
	ExecutionUnits     uint64 `json:"execution_units"`
	AnchorWindowBlocks uint64 `json:"anchor_window_blocks,omitempty"`
	AnchorWindow       uint64 `json:"anchor_window,omitempty"`
}

func (u Upgrade) Validate(context core.Hash) error {
	unified := u.Version == UnifiedUpgradeVersion
	if unified && (u.ActivationHeight != 1 || !IsUnifiedCircuit(u.Circuit)) {
		return errors.New("unified coin requires a separate chain profile from height one")
	}
	if (!unified && u.Version != UpgradeVersion && u.Version != UpgradeVersionAnchors && u.Version != UpgradeVersionBlockAnchors) || (u.Version == UpgradeVersion && u.AnchorWindow != 0) || u.AnchorWindow > 128 || (u.Version == UpgradeVersionAnchors && u.AnchorWindow == 0) || u.Mode != "experimental-devnet" || (!unified && u.Circuit != CircuitVersion) || u.ActivationHeight == 0 || u.ExecutionUnits != 100000 || context == (core.Hash{}) || u.ChainContext != context.String() {
		return errors.New("unsupported or mismatched privacy upgrade")
	}
	for _, encoded := range []string{u.VerifierKeyHash, u.ProvingKeyHash} {
		h, err := core.ParseHash(encoded)
		if err != nil || h == (core.Hash{}) || h.String() != encoded {
			return errors.New("canonical nonzero parameter hash required")
		}
	}
	if unified || u.Version == UpgradeVersionBlockAnchors {
		if u.AnchorWindow != 0 || u.AnchorWindowBlocks == 0 || u.AnchorWindowBlocks > MaxAnchorWindowBlocks {
			return errors.New("invalid block anchor window")
		}
	} else if u.AnchorWindowBlocks != 0 {
		return errors.New("block anchors require upgrade v3")
	}
	return nil
}

func (u Upgrade) Hash() core.Hash {
	raw, _ := json.Marshal(u)
	return sha256.Sum256(append([]byte("UMIQO_PRIVACY_UPGRADE_V1\x00"), raw...))
}

func LoadUpgrade(raw []byte, pinned, context core.Hash) (Upgrade, error) {
	var u Upgrade
	if len(raw) == 0 || len(raw) > 4096 || pinned == (core.Hash{}) {
		return u, errors.New("bounded pinned privacy upgrade required")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return u, errors.New("privacy upgrade must be an object")
	}
	seen := map[string]bool{}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return u, err
		}
		name, ok := key.(string)
		if !ok || seen[name] {
			return u, errors.New("duplicate upgrade field")
		}
		seen[name] = true
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return u, err
		}
	}
	if _, err := d.Token(); err != nil {
		return u, err
	}
	d = json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&u); err != nil {
		return Upgrade{}, err
	}
	var trailing any
	if err := d.Decode(&trailing); err != io.EOF {
		return Upgrade{}, errors.New("trailing upgrade JSON")
	}
	if err := u.Validate(context); err != nil {
		return Upgrade{}, err
	}
	if u.Hash() != pinned {
		return Upgrade{}, errors.New("privacy upgrade pin mismatch")
	}
	return u, nil
}
