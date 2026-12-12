package config

import (
	"flag"
	"runtime"
	"time"
)

type Config struct {
	PublicAddr   string
	AdminAddr    string
	CORSOrigins  string
	P2PAddr      string
	Seeds        string
	P2PAdvertise string
	MaxPeers     int
	AllowLAN     bool

	DataDir            string
	FullNode           bool
	StakeWallet        string
	StakePasswordStdin bool
	ValidatorKeyPath   string
	ValidatorsPath     string
	ExpectedID         string
	Managed            bool
	PairSlot           string
	PairRelay          bool
	PairReady          string

	GenesisPath       string
	GenesisPin        string
	StateUpgradesPath string
	StateUpgradesPin  string
	FinalityAPIHeight uint64
	LogixHeight       uint64
	ContractPath      string

	ProposalTimeout       time.Duration
	BlockTime             time.Duration
	EmptyBlockInterval    time.Duration
	MaxBlockBytes         int
	MaxBlockEU            uint64
	MaxBlockTxs           int
	MempoolLimit          int
	AdmissionWorkers      int
	BodyGroupCommit       bool
	ConsensusStartPeers   int
	ConsensusStartTimeout time.Duration
	Ed25519GPU            bool

	PrivacyWorkers           int
	PrivacyEnabled           bool
	PrivacyUpgradePath       string
	PrivacyUpgradePin        string
	PrivacyVerifierPath      string
	StakingEnabled           bool
	StakingUpgradePath       string
	StakingUpgradePin        string
	StakingVerifierPath      string
	StakingAuthorizationPath string

	EnableProfiling      bool
	BlockProfileRate     int
	MutexProfileFraction int
}

func Parse(fs *flag.FlagSet, args []string) (Config, error) {
	var cfg Config

	fs.StringVar(&cfg.PublicAddr, "listen", "0.0.0.0:9443", "public HTTP RPC listen address (place behind HTTPS gateway)")
	fs.StringVar(&cfg.AdminAddr, "admin-listen", "127.0.0.1:9080", "loopback admin RPC address (Bearer token in data-dir/admin.token)")
	fs.StringVar(&cfg.CORSOrigins, "cors-origins", "http://127.0.0.1:3000,http://localhost:3000", "comma-separated browser origins allowed by public RPC")
	fs.StringVar(&cfg.P2PAddr, "p2p", "127.0.0.1:7000", "TCP P2P listen address")
	fs.StringVar(&cfg.Seeds, "seeds", "", "comma-separated bootstrap peers, IP:port or hostname:port")
	fs.StringVar(&cfg.P2PAdvertise, "p2p-advertise", "", "reachable P2P IP:port for other nodes")
	fs.IntVar(&cfg.MaxPeers, "max-peers", 48, "connection limit for non-committee peers (2..256)")
	fs.BoolVar(&cfg.AllowLAN, "allow-lan-peers", false, "allow private endpoints learned from LAN peers")

	fs.StringVar(&cfg.DataDir, "data-dir", "data/umiqo-devnet-1/node-1", "durable UMIQO node data directory")
	fs.BoolVar(&cfg.FullNode, "full-node", false, "verify and relay without a consensus signing key")
	fs.StringVar(&cfg.StakeWallet, "stake-wallet", "", "local encrypted UMIQO wallet JSON for full node authentication")
	fs.BoolVar(&cfg.StakePasswordStdin, "stake-password-stdin", false, "read stake wallet password from a private pipe, never command-line arguments")
	fs.StringVar(&cfg.ValidatorKeyPath, "validator-key", "", "existing validator signing key file, overrides data-dir/validator.key")
	fs.StringVar(&cfg.ValidatorsPath, "validators", "", "shared validator registry JSON")
	fs.StringVar(&cfg.ExpectedID, "expected-validator", "", "require this validator public key before opening the chain")
	fs.BoolVar(&cfg.Managed, "managed", false, "opt in to local rolling restarts with a per-boot stop marker")
	fs.StringVar(&cfg.PairSlot, "pair-slot", "", "isolated hybrid pair only, private signer on inherited pipes")
	fs.BoolVar(&cfg.PairRelay, "pair-relay", false, "isolated pair full node, repair pending public transfers on handovers")
	fs.StringVar(&cfg.PairReady, "pair-ready", "", "isolated hybrid pair, wait for role over inherited pipes")

	fs.StringVar(&cfg.GenesisPath, "genesis", "", "canonical genesis JSON (required for native UMIQ balances)")
	fs.StringVar(&cfg.GenesisPin, "genesis-pin", "", "independently trusted genesis SHA-256; required for genesis v2")
	fs.StringVar(&cfg.StateUpgradesPath, "state-upgrades", "", "chain-bound state activation JSON")
	fs.StringVar(&cfg.StateUpgradesPin, "state-upgrades-pin", "", "SHA-256 of exact state activation file")
	fs.Uint64Var(&cfg.FinalityAPIHeight, "finality-api-height", 0, "activate read-only finality certificates at this finalized height (0 disables)")
	fs.Uint64Var(&cfg.LogixHeight, "logix-height", 0, "Logix Apps activation height for independent devnets")
	fs.StringVar(&cfg.ContractPath, "contract", "pkg/logix/contracts/counter.logix", "Logix contract to deploy")

	fs.DurationVar(&cfg.ProposalTimeout, "proposal-timeout", 0, "optional PROPOSE deadline (minimum 500ms), does not shorten voting or storage deadlines")
	fs.DurationVar(&cfg.BlockTime, "block-time", 2*time.Second, "automatic block interval")
	fs.DurationVar(&cfg.EmptyBlockInterval, "empty-block-interval", 2*time.Second, "minimum interval for idle empty proposals; transactions bypass it, zero is benchmark mode")
	fs.IntVar(&cfg.MaxBlockBytes, "max-block-bytes", 0, "local testing override for genesis max_block_bytes")
	fs.Uint64Var(&cfg.MaxBlockEU, "max-block-eu", 0, "local testing override for genesis max_block_eu")
	fs.IntVar(&cfg.MaxBlockTxs, "max-block-txs", 0, "optional testing-only transaction-count cap; zero uses bytes/EU only")
	fs.IntVar(&cfg.MempoolLimit, "mempool-limit", 100_000, "maximum transactions retained in the mempool")
	fs.IntVar(&cfg.AdmissionWorkers, "admission-workers", min(6, runtime.GOMAXPROCS(0)), "shared static signature verification workers for public and certified batches (1..16)")
	fs.BoolVar(&cfg.BodyGroupCommit, "batch-body-group-commit", false, "experimental bounded binary body segments; requires new reader, no segment GC")
	fs.IntVar(&cfg.ConsensusStartPeers, "consensus-start-peers", 0, "diagnostic startup barrier: wait for this many authenticated peers before starting APoS")
	fs.DurationVar(&cfg.ConsensusStartTimeout, "consensus-start-timeout", 30*time.Second, "timeout for the diagnostic authenticated-peer startup barrier")
	fs.BoolVar(&cfg.Ed25519GPU, "ed25519-gpu", false, "accelerate public Ed25519 verification on a local OpenCL GPU")

	fs.IntVar(&cfg.PrivacyWorkers, "privacy-workers", 2, "bounded verifier workers per admission/consensus lane (1..8)")
	fs.BoolVar(&cfg.PrivacyEnabled, "experimental-privacy", false, "enable experimental protected payments on a devnet only; requires a pinned upgrade")
	fs.StringVar(&cfg.PrivacyUpgradePath, "privacy-upgrade", "", "locally trusted privacy upgrade JSON")
	fs.StringVar(&cfg.PrivacyUpgradePin, "privacy-upgrade-pin", "", "independently pinned canonical upgrade hash")
	fs.StringVar(&cfg.PrivacyVerifierPath, "privacy-verifier-key", "", "offline-generated verifying key; never generated at startup")
	fs.BoolVar(&cfg.StakingEnabled, "experimental-staking", false, "enable threshold-authorized private staking on devnet")
	fs.StringVar(&cfg.StakingUpgradePath, "staking-upgrade", "", "locally trusted staking execution upgrade JSON")
	fs.StringVar(&cfg.StakingUpgradePin, "staking-upgrade-pin", "", "independently pinned staking upgrade hash")
	fs.StringVar(&cfg.StakingVerifierPath, "staking-verifier-key", "", "offline-generated staking verifier")
	fs.StringVar(&cfg.StakingAuthorizationPath, "staking-upgrade-authorization", "", "genesis governance threshold signatures for this upgrade")

	fs.BoolVar(&cfg.EnableProfiling, "enable-profiling", false, "expose pprof on the local admin listener")
	fs.IntVar(&cfg.BlockProfileRate, "block-profile-rate", 1_000_000, "nanoseconds sampled per blocking event when profiling is enabled")
	fs.IntVar(&cfg.MutexProfileFraction, "mutex-profile-fraction", 10, "sample one in N mutex contention events when profiling is enabled")

	if err := fs.Parse(args); err != nil {
		return Config{}, err
	}
	if cfg.FullNode {
		set := make(map[string]bool)
		fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
		if !set["data-dir"] {
			cfg.DataDir = "data/full-node"
		}
		if !set["listen"] {
			cfg.PublicAddr = "127.0.0.1:9443"
		}
	}
	return cfg, nil
}
