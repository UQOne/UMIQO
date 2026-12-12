package daemon

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/node/pair"
	"github.com/UQOne/UMIQO/pkg/staking/stakewallet"
)

func (d *service) openFence() error {
	var err error
	c := d.genesis.Consensus
	if c == nil || !c.HybridSignatures || len(c.Validators) != 2 || c.Staking != nil ||
		c.Validators[0].VotingWeight != 1 || c.Validators[1].VotingWeight != 1 ||
		(d.cfg.ExpectedID != hex.EncodeToString(c.Validators[0].ConsensusKey) && d.cfg.ExpectedID != hex.EncodeToString(c.Validators[1].ConsensusKey)) {
		return errors.New("only isolated non-staking hybrid pairs are supported")
	}
	if err := checkFullDirectory(d.cfg.DataDir); err != nil {
		return err
	}
	if _, err := peerIdentity(d.cfg.DataDir, d.genesis); err != nil {
		return err
	}
	d.fence, err = pair.OpenFence(d.cfg.PairSlot, d.genesis.GenesisHash+"/"+d.cfg.ExpectedID)
	if err != nil {
		return err
	}
	return nil
}

func (d *service) openIdentity(ctx context.Context, cancel context.CancelFunc) error {
	var err error
	if d.cfg.FullNode && d.cfg.StakeWallet != "" {
		var guard *stakewallet.Guard
		d.key, guard, err = stakewallet.Open(d.cfg.StakeWallet, d.cfg.StakePasswordStdin, d.genesis.NetworkID, d.chain)
		if err == nil {
			err = pinStakeWallet(d.cfg.DataDir, d.key, d.genesis)
		}
		if err == nil {
			go guard.Watch(ctx, cancel)
		}
	} else if d.cfg.FullNode {
		d.key, err = peerIdentity(d.cfg.DataDir, d.genesis)
	} else if d.supervised {
		pipe := os.Stdout
		os.Stdout = os.Stderr
		d.key, err = pair.Attach(os.Stdin, pipe)
	} else if d.cfg.ValidatorKeyPath != "" {
		var raw []byte
		raw, err = os.ReadFile(d.cfg.ValidatorKeyPath)
		if err == nil {
			d.key, err = signing.ParsePrivate(raw)
			clear(raw)
		}
	} else {
		d.key, err = loadOrCreateKey(filepath.Join(d.cfg.DataDir, "validator.key"))
	}
	if err != nil {
		return err
	}
	if d.cfg.ProposalTimeout != 0 && d.cfg.ProposalTimeout < 500*time.Millisecond {
		return errors.New("invalid proposal timeout")
	}
	if d.cfg.ExpectedID != "" && hex.EncodeToString(signing.Public(d.key)) != d.cfg.ExpectedID {
		return errors.New("unexpected validator identity")
	}
	return nil
}

func loadOrCreateKey(path string) (signing.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err == nil {
		return signing.ParsePrivate(raw)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err = os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	_, key, err := core.GenerateKey()
	if err != nil {
		return nil, err
	}
	if err = os.WriteFile(path, key, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}
