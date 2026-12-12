package daemon

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/genesis"
	"github.com/UQOne/UMIQO/pkg/privacy/shielded"
)

type stakingConfig struct {
	upgrade       shielded.BridgeUpgrade
	verifier      []byte
	authorization shielded.BridgeAuthorization
}

func loadStakingConfig(enabled bool, manifest, pinText, keyPath, authPath string, d genesis.Document, privacy *privacyConfig) (*stakingConfig, error) {
	if !enabled {
		if manifest != "" || pinText != "" || keyPath != "" || authPath != "" {
			return nil, errors.New("staking parameters require --experimental-staking")
		}
		return nil, nil
	}
	if privacy == nil || d.Consensus == nil || d.Consensus.Staking == nil ||
		!strings.Contains(strings.ToLower(d.NetworkID), "devnet") ||
		strings.Contains(strings.ToLower(d.NetworkID), "mainnet") {
		return nil, errors.New("staking execution requires governed devnet and pinned privacy")
	}
	if manifest == "" || pinText == "" || keyPath == "" || authPath == "" {
		return nil, errors.New("staking upgrade, independent pin, verifier and threshold authorization required")
	}
	genesisHash, _ := core.ParseHash(d.GenesisHash)
	chain := core.ChainContextID(d.NetworkID, genesisHash)
	pin, e := core.ParseHash(pinText)
	if e != nil {
		return nil, e
	}
	raw, e := readBounded(manifest, 4096)
	if e != nil {
		return nil, e
	}
	u, e := shielded.LoadBridgeUpgrade(raw, pin, chain, privacy.upgrade.Hash(), privacy.upgrade.ActivationHeight)
	if e != nil {
		return nil, e
	}
	key, e := readBounded(keyPath, shielded.MaxVerifierKeyBytes)
	if e != nil {
		return nil, e
	}
	keyPin, _ := core.ParseHash(u.VerifierKeyHash)
	if _, e = shielded.LoadBridgeVerifier(key, keyPin, chain, u.ActivationHeight); e != nil {
		return nil, e
	}
	raw, e = readBounded(authPath, 32<<10)
	if e != nil {
		return nil, e
	}
	var auth shielded.BridgeAuthorization
	if e = core.DecodeStrictJSON(raw, &auth); e != nil {
		return nil, e
	}
	if e = auth.Validate(d.Consensus.Governance, genesisHash, chain, privacy.upgrade, u); e != nil {
		return nil, e
	}
	return &stakingConfig{u, key, auth}, nil
}

func ensureStakingPin(dir string, cfg *stakingConfig, height, delay uint64) error {
	return stakingPin(dir, cfg, height, delay, true)
}

func stakingPin(dir string, cfg *stakingConfig, height, delay uint64, write bool) error {
	path := filepath.Join(dir, "staking-execution-upgrade.pin")
	successor := filepath.Join(dir, "staking-personal-addresses.pin")
	rates := filepath.Join(dir, "staking-five-tiers.pin")
	if cfg != nil && cfg.upgrade.FiveTierHeight != 0 {
		if _, err := os.Stat(successor); err == nil || !errors.Is(err, os.ErrNotExist) {
			return errors.New("incompatible personal address successor")
		}
		successor = rates
	} else if _, err := os.Stat(rates); err == nil || !errors.Is(err, os.ErrNotExist) {
		return errors.New("persisted five-tier upgrade required")
	}
	parent := core.Hash{}
	if cfg != nil {
		parent = cfg.upgrade.PreviousPin()
	}
	if parent != (core.Hash{}) {
		raw, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(raw, []byte(parent.String()+"\n")) {
			return errors.New("scheduled staking rules require the original pinned staking manifest")
		}
		path = successor
	} else if _, err := os.Stat(successor); err == nil || !errors.Is(err, os.ErrNotExist) {
		return errors.New("persisted personal address upgrade required")
	}
	raw, e := os.ReadFile(path)
	if e == nil {
		if cfg == nil || !bytes.Equal(raw, []byte(cfg.upgrade.Hash().String()+"\n")) {
			return errors.New("persisted staking upgrade pin mismatch; refusing restart")
		}
		return nil
	}
	if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if cfg == nil {
		return nil
	}
	activation := cfg.upgrade.RuleHeight()
	if activation <= height || activation-height < delay || cfg.authorization.ProposedHeight > height {
		return errors.New("first staking activation must respect governance delay from current finalized head")
	}
	if !write {
		return nil
	}
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	_, e = f.WriteString(cfg.upgrade.Hash().String() + "\n")
	if e == nil {
		e = f.Sync()
	}
	closeErr := f.Close()
	if e != nil {
		return e
	}
	return closeErr
}
