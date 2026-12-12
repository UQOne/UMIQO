package daemon

import (
	"errors"
	"path/filepath"
	"strings"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/genesis"
	"github.com/UQOne/UMIQO/pkg/privacy/shielded"
)

func (d *service) loadChain() error {
	var err error
	if d.cfg.GenesisPath == "" {
		return errors.New("signed UMIQO genesis is required")
	}
	d.genesis, err = genesis.Load(d.cfg.GenesisPath)
	if err != nil {
		return err
	}
	if d.cfg.PairRelay {
		c := d.genesis.Consensus
		if !d.cfg.FullNode || d.cfg.PairReady != "" || c == nil || !c.HybridSignatures || len(c.Validators) != 2 || c.Staking != nil {
			return errors.New("pair relay requires an isolated hybrid pair follower")
		}
	}
	if d.cfg.FullNode && (d.genesis.Consensus == nil || d.cfg.GenesisPin == "") {
		return errors.New("full node requires a pinned genesis with a committee")
	}
	if d.cfg.FullNode && d.genesis.Consensus.Staking != nil && d.cfg.StakeWallet == "" {
		return errors.New("staking network requires -stake-wallet with an encrypted local hybrid wallet")
	}
	if d.cfg.FullNode && d.genesis.Consensus.Staking == nil && (d.cfg.StakeWallet != "" || d.cfg.StakePasswordStdin) {
		return errors.New("this genesis has no staking factory")
	}
	if err = validateStartupGenesis(d.genesis, d.cfg.GenesisPin, d.cfg.DataDir); err != nil {
		return err
	}
	if d.genesis.Consensus != nil && (d.cfg.MaxBlockBytes != 0 || d.cfg.MaxBlockEU != 0) {
		return errors.New("genesis v2 forbids consensus overrides")
	}
	genesisDigest, err := core.ParseHash(d.genesis.GenesisHash)
	if err != nil {
		return err
	}
	d.chain = core.ChainContextID(d.genesis.NetworkID, genesisDigest)
	d.stateRules, err = loadStateUpgrades(d.cfg.StateUpgradesPath, d.cfg.StateUpgradesPin, d.chain)
	if err != nil {
		return err
	}
	d.privacy, err = loadPrivacyConfig(d.cfg.PrivacyEnabled, d.cfg.PrivacyUpgradePath, d.cfg.PrivacyUpgradePin, d.cfg.PrivacyVerifierPath, d.genesis.NetworkID, d.chain)
	if err != nil {
		return err
	}
	if d.cfg.PrivacyWorkers < 1 || d.cfg.PrivacyWorkers > 8 {
		return errors.New("privacy-workers must be 1..8")
	}
	if d.privacy != nil {
		d.privacy.workers = d.cfg.PrivacyWorkers
	}
	d.staking, err = loadStakingConfig(
		d.cfg.StakingEnabled,
		d.cfg.StakingUpgradePath,
		d.cfg.StakingUpgradePin,
		d.cfg.StakingVerifierPath,
		d.cfg.StakingAuthorizationPath,
		d.genesis,
		d.privacy,
	)
	if err != nil {
		return err
	}
	if d.cfg.FullNode && d.cfg.StakeWallet != "" && (d.staking == nil || d.staking.upgrade.Version != shielded.BridgeUpgradeVersion) {
		return errors.New("personal staking addresses require an approved upgrade, stake wallet was not opened")
	}
	if d.staking != nil {
		d.privacy.staking = d.staking
	}
	cleanDataDir := strings.ToLower(filepath.Clean(d.cfg.DataDir))
	if strings.Contains(cleanDataDir, "kinetra-legacy") {
		return errors.New("legacy Kinetra data is diagnostic-only and cannot be auto-loaded by UMIQO")
	}
	return nil
}

func (d *service) pinUpgrades() error {
	var err error
	var upgradeDelay uint64
	if d.genesis.Consensus != nil {
		upgradeDelay = d.genesis.Consensus.Governance.MinDelayBlocks
	}
	stakingReference := d.height
	if d.cfg.FullNode && d.height == 0 && d.staking != nil {
		stakingReference = d.staking.authorization.ProposedHeight
		if err := pinFollowerParent(d.cfg.DataDir, d.staking); err != nil {
			return err
		}
	}
	if err = privacyPin(d.cfg.DataDir, d.privacy, d.height, false); err != nil {
		return err
	}
	if err = stakingPin(d.cfg.DataDir, d.staking, stakingReference, upgradeDelay, false); err != nil {
		return err
	}
	if err = pinStateUpgrades(d.cfg.DataDir, d.stateRules, d.height, upgradeDelay); err != nil {
		return err
	}
	if err = ensurePrivacyPin(d.cfg.DataDir, d.privacy, d.height); err != nil {
		return err
	}
	if err = ensureStakingPin(d.cfg.DataDir, d.staking, stakingReference, upgradeDelay); err != nil {
		return err
	}
	return nil
}
