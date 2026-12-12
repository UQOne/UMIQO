package daemon

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/UQOne/UMIQO/pkg/block"
	"github.com/UQOne/UMIQO/pkg/config"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/edverify"
	"github.com/UQOne/UMIQO/pkg/core/genesis"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/core/workpool"
	"github.com/UQOne/UMIQO/pkg/node"
	"github.com/UQOne/UMIQO/pkg/node/internal/adminauth"
	"github.com/UQOne/UMIQO/pkg/node/pair"
	"github.com/UQOne/UMIQO/pkg/node/rollout"
	"github.com/UQOne/UMIQO/pkg/storage"
)

type service struct {
	cfg        config.Config
	supervised bool
	genesis    genesis.Document
	chain      core.Hash
	privacy    *privacyConfig
	staking    *stakingConfig
	stateRules block.StateUpgrades

	key    signing.PrivateKey
	fence  *pair.Fence
	db     *storage.File
	node   *node.Node
	height uint64
}

func Run(cfg config.Config) error {
	d := &service{cfg: cfg}
	if err := d.checkMode(); err != nil {
		return err
	}
	if d.cfg.Ed25519GPU {
		stop, err := edverify.Enable()
		if err != nil {
			return err
		}
		defer stop()
	}
	validationPool, err := workpool.New(d.cfg.AdmissionWorkers)
	if err != nil {
		return err
	}

	if err := d.loadChain(); err != nil {
		return err
	}
	if d.cfg.EnableProfiling {
		runtime.SetBlockProfileRate(d.cfg.BlockProfileRate)
		runtime.SetMutexProfileFraction(d.cfg.MutexProfileFraction)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if d.supervised {
		if err := d.openFence(); err != nil {
			return err
		}
		defer d.fence.Close()
	}
	if err := d.openIdentity(ctx, cancel); err != nil {
		return err
	}
	if d.cfg.Managed {
		if d.cfg.ValidatorKeyPath != "" || d.cfg.StakingEnabled || d.cfg.LogixHeight != 0 ||
			d.cfg.BodyGroupCommit || d.cfg.MaxBlockTxs != 0 || d.cfg.EnableProfiling {
			return errors.New("unsupported managed launch profile")
		}
		if d.genesis.Consensus == nil {
			return errors.New("managed restarts require a pinned committee")
		}
		release, manageErr := rollout.Managed(ctx, cancel, d.cfg.DataDir, hex.EncodeToString(signing.Public(d.key)), rollout.Chain(d.genesis), d.cfg.FinalityAPIHeight)
		if manageErr != nil {
			return manageErr
		}
		defer release()
	}

	return d.recoverChain(ctx, cancel, validationPool)
}

func (d *service) checkMode() error {
	if err := adminauth.CheckAddress(d.cfg.AdminAddr); err != nil {
		return err
	}
	if d.cfg.PairReady != "" && (!d.cfg.FullNode || d.cfg.PairSlot != "" || d.cfg.StakeWallet != "" || d.cfg.StakePasswordStdin) {
		return errors.New("invalid warm follower settings")
	}
	d.supervised = d.cfg.PairSlot != ""
	if d.supervised && (d.cfg.FullNode || d.cfg.Managed || d.cfg.ExpectedID == "" ||
		d.cfg.ValidatorKeyPath != "" || d.cfg.GenesisPin == "" || d.cfg.ValidatorsPath != "") {
		return errors.New("incompatible supervised slot launch")
	}
	if !d.cfg.FullNode && (d.cfg.StakeWallet != "" || d.cfg.StakePasswordStdin) {
		return errors.New("stake wallet settings require -full-node")
	}
	if d.cfg.FullNode {
		if d.cfg.Managed || d.cfg.ValidatorKeyPath != "" || d.cfg.ExpectedID != "" || d.cfg.ValidatorsPath != "" || d.cfg.ConsensusStartPeers != 0 {
			return errors.New("full-node mode cannot use validator or managed signing settings")
		}
		if err := checkFullDirectory(d.cfg.DataDir); err != nil {
			return err
		}
	} else if !d.supervised && hasFullIdentity(d.cfg.DataDir) {
		return errors.New("full-node directory cannot hold a validator, start with -full-node")
	}
	return nil
}
