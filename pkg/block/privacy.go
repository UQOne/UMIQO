package block

import (
	"errors"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/privacy/shielded"
	"github.com/UQOne/UMIQO/pkg/state"
	"github.com/UQOne/UMIQO/pkg/storage"
)

var ErrUnifiedTransfer = errors.New("native UMIQ transfers require a unified payment proof")
var ErrPrivacyInactive = errors.New("protected payments are not active at this height")

type privacyRuntime struct {
	activation   uint64
	pipeline     *privacyPipeline
	upgradeHash  core.Hash
	upgrade      *shielded.Upgrade
	anchorWindow uint64
	anchorBlocks uint64
}

func (e *Engine) queuePrivacyIndexLocked(b core.Block) {
	if e.privacy == nil || b.Header.Height < e.privacy.activation {
		return
	}
	if disk, ok := e.store.(storage.PrivacyIndexAdapter); ok {
		disk.QueuePrivacyIndex(storage.PrivacyIndexCheckpoint{Chain: e.chainContext, Height: b.Header.Height, BlockHash: b.Hash(), StateRoot: b.Header.StateRoot, Tree: e.state.PrivacyTreeIndex()})
	}
}

func (e *Engine) ConfigurePrivacyUpgrade(upgrade shielded.Upgrade, key []byte) (core.Hash, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	chain := e.chainContext
	if err := upgrade.Validate(chain); err != nil {
		return core.Hash{}, err
	}
	if upgrade.ExecutionUnits != ShieldedExecutionUnits {
		return core.Hash{}, errors.New("privacy EU mismatch")
	}
	pin, err := core.ParseHash(upgrade.VerifierKeyHash)
	if err != nil {
		return core.Hash{}, err
	}
	if shielded.IsUnifiedCircuit(upgrade.Circuit) && e.state.SignatureMode() != state.HybridSignatures {
		return core.Hash{}, errors.New("unified profile requires hybrid governance and validator signatures")
	}
	if err := e.configurePrivacyLocked(upgrade.ActivationHeight, key, pin, upgrade.Circuit); err != nil {
		return core.Hash{}, err
	}
	e.privacy.upgradeHash = upgrade.Hash()
	e.unified.Store(shielded.IsUnifiedCircuit(upgrade.Circuit))
	e.direct.Store(upgrade.Circuit == shielded.DirectCircuitVersion)
	copy := upgrade
	e.privacy.upgrade = &copy
	e.privacy.anchorWindow = upgrade.AnchorWindow
	e.privacy.anchorBlocks = upgrade.AnchorWindowBlocks
	return upgrade.Hash(), nil
}

type PrivacyProtocolInfo struct {
	AnchorWindow       uint64 `json:"anchor_window,omitempty"`
	AnchorWindowBlocks uint64 `json:"anchor_window_blocks,omitempty"`
	Configured         bool   `json:"configured"`
	TransfersEnabled   bool   `json:"transfers_enabled"`
	ActivationHeight   uint64 `json:"activation_height"`
	UpgradeHash        string `json:"upgrade_hash,omitempty"`
	VerifierKeyHash    string `json:"verifier_key_hash,omitempty"`
	ProvingKeyHash     string `json:"proving_key_hash,omitempty"`
	Circuit            string `json:"circuit"`
	ExecutionUnits     uint64 `json:"execution_units"`
	Experimental       bool   `json:"experimental"`
}

func (e *Engine) PrivacyInfo(height uint64) PrivacyProtocolInfo {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := PrivacyProtocolInfo{Circuit: shielded.CircuitVersion, ExecutionUnits: ShieldedExecutionUnits, Experimental: true}
	if e.privacy == nil {
		return out
	}
	out.Configured = true
	out.AnchorWindow = e.privacy.anchorWindow
	out.AnchorWindowBlocks = e.privacy.anchorBlocks
	out.ActivationHeight = e.privacy.activation
	out.TransfersEnabled = height >= e.privacy.activation
	if e.privacy.upgrade != nil {
		out.Circuit = e.privacy.upgrade.Circuit
		out.UpgradeHash = e.privacy.upgradeHash.String()
		out.VerifierKeyHash = e.privacy.upgrade.VerifierKeyHash
		out.ProvingKeyHash = e.privacy.upgrade.ProvingKeyHash
	}
	return out
}

func (e *Engine) ConfigurePrivacy(activation uint64, verifyingKey []byte, pinnedHash [32]byte) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.configurePrivacyLocked(activation, verifyingKey, pinnedHash, shielded.CircuitVersion)
}
func (e *Engine) configurePrivacyLocked(activation uint64, verifyingKey []byte, pinnedHash [32]byte, circuit string) error {
	if activation == 0 || !core.ValidChainContext(e.chainContext) || e.privacy != nil || len(e.artifacts) != 0 {
		return errors.New("privacy requires chain context, nonzero activation and pristine configuration")
	}
	pipeline, err := newPrivacyPipeline(verifyingKey, pinnedHash, e.chainContext, e.privacyWorkers, circuit)
	if err != nil {
		return err
	}
	e.privacy = &privacyRuntime{activation: activation, pipeline: pipeline}
	return nil
}

func (e *Engine) verifyPrivacyLocked(tx core.Transaction, height uint64) (shielded.VerifiedOperation, error) {
	if e.privacy == nil || height < e.privacy.activation {
		return shielded.VerifiedOperation{}, ErrPrivacyInactive
	}
	if tx.MaxExecutionUnits != ShieldedExecutionUnits {
		return shielded.VerifiedOperation{}, errors.New("invalid privacy execution unit reservation")
	}
	if err := tx.CheckChainWindow(e.chainContext, height, e.maxTxTTLBlocks, true); err != nil {
		return shielded.VerifiedOperation{}, err
	}
	return e.privacy.pipeline.verify(tx, height, false)
}

func (p *privacyRuntime) policy() state.PrivacyAnchorPolicy {
	return state.PrivacyAnchorPolicy{Transitions: p.anchorWindow, Blocks: p.anchorBlocks, Activation: p.activation}
}

func (e *Engine) ValidatePrivacyAdmission(tx core.Transaction) error {
	if err := tx.CheckMessagePolicy(); err != nil {
		return err
	}
	if err := e.CheckSignaturePolicy(tx); err != nil {
		return err
	}
	if tx.Kind != core.TxShielded {
		return nil
	}
	if err := tx.Verify(); err != nil {
		return err
	}
	tx = tx.ClonePrivacyPayload()
	e.mu.Lock()
	p := e.privacy
	chain, ttl, height := e.chainContext, e.maxTxTTLBlocks, e.store.Height()+1
	e.mu.Unlock()
	if p == nil || height < p.activation {
		return ErrPrivacyInactive
	}
	if tx.MaxExecutionUnits != ShieldedExecutionUnits {
		return errors.New("invalid privacy execution unit reservation")
	}
	if err := tx.CheckChainWindow(chain, height, ttl, true); err != nil {
		return err
	}
	token, err := p.pipeline.verify(tx, height, true)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	height = e.store.Height() + 1
	if e.privacy != p || e.chainContext != chain || height < p.activation {
		return errors.New("privacy configuration changed during verification")
	}
	if err := tx.CheckChainWindow(chain, height, e.maxTxTTLBlocks, true); err != nil {
		return err
	}
	if err := checkSignatureMode(e.state, tx, e.state.SignatureMode()); err != nil {
		return err
	}
	return e.state.ValidateVerifiedPrivacy(token, [32]byte(chain), height, p.policy())
}
