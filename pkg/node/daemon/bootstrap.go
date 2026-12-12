package daemon

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"reflect"

	"github.com/UQOne/UMIQO/pkg/block"
	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/genesis"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/logix"
	"github.com/UQOne/UMIQO/pkg/logix/uvm"
	"github.com/UQOne/UMIQO/pkg/mempool"
	"github.com/UQOne/UMIQO/pkg/node"
	"github.com/UQOne/UMIQO/pkg/state"
	"github.com/UQOne/UMIQO/pkg/storage"
)

func newNode(
	key signing.PrivateKey,
	contractPath, validatorsPath, genesisPath string,
	db *storage.File,
	limits block.Limits,
	mempoolLimit int,
	privacyOptions *privacyConfig,
	logixHeight uint64,
	stateRules block.StateUpgrades,
) (*node.Node, error) {
	src, err := os.ReadFile(contractPath)
	if err != nil {
		return nil, err
	}
	program, err := logix.Compile(string(src))
	if err != nil {
		return nil, err
	}
	st := state.New()
	configuredLimits := block.DefaultLimits()
	if genesisPath == "" {
		return nil, core.ErrChainContext
	}
	genesisDocument, err := genesis.Load(genesisPath)
	if err != nil {
		return nil, err
	}
	if genesisDocument.Protocol.MaxBlockBytes > 0 {
		configuredLimits.MaxBytes = genesisDocument.Protocol.MaxBlockBytes
		configuredLimits.MaxExecutionUnits = genesisDocument.Protocol.MaxBlockExecutionUnits
	}
	if limits.MaxBytes > 0 {
		configuredLimits.MaxBytes = limits.MaxBytes
	}
	if limits.MaxExecutionUnits > 0 {
		configuredLimits.MaxExecutionUnits = limits.MaxExecutionUnits
	}
	snapshotHeight := uint64(0)
	genesisHash, err := core.ParseHash(genesisDocument.GenesisHash)
	if err != nil {
		return nil, err
	}
	chainContext := core.ChainContextID(genesisDocument.NetworkID, genesisHash)
	if err := stateRules.Validate(chainContext); err != nil {
		return nil, err
	}
	if height, restored, readErr := db.RestoreState(chainContext); readErr == nil {
		st = restored
		snapshotHeight = height
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return nil, readErr
	}
	if snapshotHeight == 0 {
		if applyErr := genesisDocument.Apply(st); applyErr != nil {
			return nil, applyErr
		}
	}
	if genesisDocument.Consensus != nil {
		if err := st.ValidateStakingGenesis(genesisDocument.Consensus.Staking, chainContext, snapshotHeight); err != nil {
			return nil, err
		}
	} else if err := st.ValidateStakingGenesis(nil, chainContext, snapshotHeight); err != nil {
		return nil, err
	}
	validators, err := genesisValidators(genesisDocument, validatorsPath, key)
	if err != nil {
		return nil, err
	}
	if genesisDocument.Consensus != nil {
		if limits.MaxBytes != 0 || limits.MaxExecutionUnits != 0 {
			return nil, errors.New("genesis v2 forbids block limit overrides")
		}
		contractHash := sha256.Sum256(src)
		if hex.EncodeToString(contractHash[:]) != genesisDocument.Consensus.ContractHash {
			return nil, errors.New("contract does not match genesis")
		}
		if err = checkGenesisPrivacy(genesisDocument, privacyOptions); err != nil {
			return nil, err
		}
		if initial, ok := st.ValidatorSet(0); ok {
			expected := state.New()
			if err = expected.InitializeSignatureEpoch(
				genesisDocument.EpochLength(),
				append([]core.ProtocolValidator(nil), genesisDocument.Consensus.Validators...),
				genesisDocument.Consensus.SignaturePolicy(),
			); err != nil {
				return nil, err
			}
			record, _ := expected.ValidatorSet(0)
			if !reflect.DeepEqual(initial, record) || st.Epoch().EpochEndHeight-st.Epoch().EpochStartHeight+1 != genesisDocument.EpochLength() {
				return nil, errors.New("snapshot consensus differs from genesis")
			}
		}
	}
	engine := block.New(st, db, uvm.New(100_000), block.CommitmentVerifier{})
	if genesisDocument.Consensus != nil {
		if err = engine.ConfigureGovernance(genesisDocument.Consensus.Governance); err != nil {
			return nil, err
		}
	}
	if err = engine.SetLimits(configuredLimits); err != nil {
		return nil, err
	}
	if err = engine.Deploy(program); err != nil {
		return nil, err
	}
	if snapshotHeight == 0 {
		protocolValidators := make([]core.ProtocolValidator, 0, len(validators))
		for _, validator := range validators {
			protocolValidators = append(protocolValidators, core.ProtocolValidator{
				ValidatorID:  hex.EncodeToString(validator.ID),
				ConsensusKey: validator.ID,
				VotingWeight: validator.Stake,
			})
		}
		var policy *core.GovernancePolicy
		if genesisDocument.Consensus != nil {
			policy = genesisDocument.Consensus.SignaturePolicy()
		}
		if err = engine.InitializeSignatureEpoch(genesisDocument.EpochLength(), protocolValidators, policy); err != nil {
			return nil, err
		}
	}
	if len(validators) > 0 {
		engine.ConfigureProtocol(genesisDocument.NetworkID, validators[0].ID)
	}
	if !core.ValidChainContext(chainContext) {
		return nil, core.ErrChainContext
	}
	if err = engine.ConfigureChain(chainContext, genesisDocument.Protocol.MaxTxTTLBlocks); err != nil {
		return nil, err
	}
	if err = engine.ConfigureStateUpgrades(stateRules); err != nil {
		return nil, err
	}
	if privacyOptions != nil {
		if privacyOptions.workers != 0 {
			if err = engine.ConfigurePrivacyWorkers(privacyOptions.workers); err != nil {
				return nil, err
			}
		}
		if _, err = engine.ConfigurePrivacyUpgrade(privacyOptions.upgrade, privacyOptions.verifier); err != nil {
			return nil, err
		}
		if privacyOptions.staking != nil {
			if _, err = engine.ConfigureStakingUpgrade(privacyOptions.staking.upgrade, privacyOptions.staking.verifier); err != nil {
				return nil, err
			}
		}
	}
	if _, active := st.StakingExecution(); active && (privacyOptions == nil || privacyOptions.staking == nil) {
		return nil, errors.New("checkpoint requires pinned staking execution configuration")
	}
	if err = engine.ConfigureLogix(chainContext, logixHeight, snapshotHeight); err != nil {
		return nil, err
	}
	if err = engine.Recover(snapshotHeight); err != nil {
		return nil, err
	}
	apos, err := consensus.New(validators)
	if err != nil {
		return nil, err
	}
	if mempoolLimit <= 0 {
		return nil, errors.New("mempool limit must be positive")
	}
	n := node.New(mempool.New(mempoolLimit), engine, db, nil, apos, key)
	n.ChainContext = chainContext
	n.MaxTxTTLBlocks = genesisDocument.Protocol.MaxTxTTLBlocks
	return n, nil
}
