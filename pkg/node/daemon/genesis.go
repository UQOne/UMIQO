package daemon

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/genesis"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

func genesisValidators(d genesis.Document, path string, key signing.PrivateKey) ([]consensus.Validator, error) {
	if d.Consensus == nil {
		return loadValidators(path, key)
	}
	if path != "" {
		return nil, errors.New("genesis v2 embeds validators; --validators must be omitted")
	}
	out := make([]consensus.Validator, len(d.Consensus.Validators))
	for i, v := range d.Consensus.Validators {
		out[i] = consensus.Validator{ID: bytes.Clone(v.ConsensusKey), Stake: v.VotingWeight}
	}
	return out, nil
}

func ensureGenesisPin(dir, pin string) error {
	path := filepath.Join(dir, "genesis.pin")
	expected := []byte(pin + "\n")
	raw, err := os.ReadFile(path)
	if err == nil {
		if !bytes.Equal(raw, expected) {
			return errors.New("persisted genesis pin mismatch")
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(expected)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func validateStartupGenesis(d genesis.Document, pin, dir string) error {
	_, err := os.Stat(filepath.Join(dir, "genesis.pin"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if d.Consensus == nil && pin == "" && errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err = d.ValidatePin(pin); err != nil {
		return err
	}
	return ensureGenesisPin(dir, d.GenesisHash)
}

func checkGenesisPrivacy(d genesis.Document, cfg *privacyConfig) error {
	if d.Consensus == nil {
		return nil
	}
	p := d.Consensus.Privacy
	if p == nil {
		if cfg != nil {
			if cfg.staking != nil {
				genesisHash, err := core.ParseHash(d.GenesisHash)
				if err != nil {
					return err
				}
				chain := core.ChainContextID(d.NetworkID, genesisHash)
				return cfg.staking.authorization.Validate(d.Consensus.Governance, genesisHash, chain, cfg.upgrade, cfg.staking.upgrade)
			}
			return errors.New("privacy not authorized by genesis")
		}
		return nil
	}
	if cfg == nil {
		return errors.New("genesis requires pinned privacy configuration")
	}
	u := cfg.upgrade
	if p.Circuit != u.Circuit || p.VerifierKeyHash != u.VerifierKeyHash ||
		p.ProvingKeyHash != u.ProvingKeyHash || p.ActivationHeight != u.ActivationHeight ||
		p.ExecutionUnits != u.ExecutionUnits || p.AnchorWindow != u.AnchorWindow ||
		p.AnchorWindowBlocks != u.AnchorWindowBlocks {
		return errors.New("privacy configuration differs from genesis")
	}
	return nil
}
