package daemon

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/privacy/shielded"
)

type privacyConfig struct {
	workers  int
	upgrade  shielded.Upgrade
	verifier []byte
	staking  *stakingConfig
}

func readBounded(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > max {
		return nil, errors.New("privacy parameter file exceeds size limit")
	}
	return raw, nil
}

func loadPrivacyConfig(enabled bool, manifestPath, pinText, keyPath, network string, chain core.Hash) (*privacyConfig, error) {
	if !enabled {
		if manifestPath != "" || pinText != "" || keyPath != "" {
			return nil, errors.New("privacy parameters require --experimental-privacy")
		}
		return nil, nil
	}
	if strings.Contains(strings.ToLower(network), "mainnet") || !strings.Contains(strings.ToLower(network), "devnet") {
		return nil, errors.New("experimental privacy is restricted to explicitly named devnet networks")
	}
	if manifestPath == "" || pinText == "" || keyPath == "" {
		return nil, errors.New("privacy upgrade, independent upgrade pin and verifier key are required")
	}
	pin, err := core.ParseHash(pinText)
	if err != nil {
		return nil, err
	}
	raw, err := readBounded(manifestPath, 4096)
	if err != nil {
		return nil, err
	}
	upgrade, err := shielded.LoadUpgrade(raw, pin, chain)
	if err != nil {
		return nil, err
	}
	key, err := readBounded(keyPath, shielded.MaxVerifierKeyBytes)
	if err != nil {
		return nil, err
	}
	vkPin, err := core.ParseHash(upgrade.VerifierKeyHash)
	if err != nil {
		return nil, err
	}
	if _, err := shielded.LoadPaymentVerifier(key, vkPin, chain, upgrade.Circuit); err != nil {
		return nil, err
	}
	return &privacyConfig{upgrade: upgrade, verifier: key}, nil
}

func ensurePrivacyPin(dir string, cfg *privacyConfig, height uint64) error {
	return privacyPin(dir, cfg, height, true)
}

func privacyPin(dir string, cfg *privacyConfig, height uint64, write bool) error {
	path := filepath.Join(dir, "privacy-upgrade.pin")
	raw, err := os.ReadFile(path)
	if err == nil {
		if cfg == nil || !bytes.Equal(raw, []byte(cfg.upgrade.Hash().String()+"\n")) {
			return errors.New("persisted privacy upgrade pin mismatch; refusing restart")
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if cfg == nil {
		return nil
	}
	if cfg.upgrade.ActivationHeight <= height {
		return errors.New("first privacy configuration must activate after the existing chain head")
	}
	if !write {
		return nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, writeErr := f.WriteString(cfg.upgrade.Hash().String() + "\n")
	if writeErr == nil {
		writeErr = f.Sync()
	}
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}
