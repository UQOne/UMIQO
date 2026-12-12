package genesis

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"os"
	"strconv"
	"strings"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/state"
)

const NetworkPrefix = "umiqo-devnet-1-"

type Allocation struct {
	Address string `json:"address"`
	Amount  string `json:"amount"`
	Role    string `json:"role"`
}

type NativeAsset struct {
	Symbol      string       `json:"symbol"`
	Decimals    uint8        `json:"decimals"`
	TotalSupply string       `json:"total_supply"`
	Allocations []Allocation `json:"allocations"`
}

type ProtocolConfig struct {
	MaxBlockBytes          int    `json:"max_block_bytes"`
	MaxBlockExecutionUnits uint64 `json:"max_block_eu"`
	MaxTxTTLBlocks         uint64 `json:"max_tx_ttl_blocks"`
	TransactionFormat      string `json:"transaction_format"`
	ConsensusFormat        string `json:"consensus_format"`
	AccountSchema          string `json:"account_schema"`
}

type Document struct {
	Consensus    *ConsensusConfig `json:"consensus,omitempty"`
	NetworkID    string           `json:"network_id"`
	GenesisHash  string           `json:"genesis_hash"`
	AuthorityKey string           `json:"authority_key"`
	Signature    string           `json:"signature"`
	Protocol     ProtocolConfig   `json:"protocol,omitempty"`
	NativeAsset  NativeAsset      `json:"native_asset"`
}

func (d Document) signingBytes() ([]byte, error) {
	d.NetworkID, d.GenesisHash, d.Signature = "", "", ""
	return json.Marshal(d)
}

func (d Document) Hash() ([32]byte, error) {
	raw, err := d.signingBytes()
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(raw), nil
}

func (d *Document) Sign(key signing.PrivateKey) error {
	d.Signature = ""
	if !signing.ValidKey(key) {
		return errors.New("invalid genesis authority key")
	}
	d.AuthorityKey = hex.EncodeToString(signing.Public(key))
	hash, err := d.Hash()
	if err != nil {
		return err
	}
	d.GenesisHash = hex.EncodeToString(hash[:])
	d.NetworkID = NetworkPrefix + d.GenesisHash[:12]
	sig, err := signing.Sign(key, hash[:])
	if err != nil {
		return err
	}
	d.Signature = hex.EncodeToString(sig)
	return nil
}

func Load(path string) (Document, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Document{}, err
	}
	var document Document
	if len(raw) > 16<<20 {
		return Document{}, errors.New("genesis exceeds size limit")
	}
	if err = core.DecodeStrictJSON(raw, &document); err != nil {
		return Document{}, err
	}
	if err = document.Validate(); err != nil {
		return Document{}, err
	}
	return document, nil
}

func (d Document) Validate() error {
	if d.Consensus != nil {
		if d.Protocol.MaxBlockBytes <= 2048 || d.Protocol.MaxBlockExecutionUnits == 0 {
			return errors.New("genesis v2 requires explicit block limits")
		}
		if err := d.Consensus.Validate(); err != nil {
			return err
		}
	}
	hash, err := d.Hash()
	if err != nil {
		return err
	}
	expectedHash := hex.EncodeToString(hash[:])
	if d.GenesisHash != expectedHash || d.NetworkID != NetworkPrefix+expectedHash[:12] {
		return fmt.Errorf("genesis identity mismatch for network_id %q", d.NetworkID)
	}
	authority, keyErr := hex.DecodeString(d.AuthorityKey)
	signature, signatureErr := hex.DecodeString(d.Signature)
	if d.Consensus != nil && d.Consensus.HybridSignatures && !signing.IsHybrid(authority) {
		return errors.New("hybrid genesis authority required")
	}
	if keyErr != nil || signatureErr != nil || !signing.ValidAuthority(authority) || !signing.Verify(authority, hash[:], signature) {
		return errors.New("invalid genesis signature")
	}
	if !strings.HasPrefix(d.NetworkID, NetworkPrefix) {
		return errors.New("invalid UMIQO network prefix")
	}
	if d.NativeAsset.Symbol != core.NativeAssetUMIQ || d.NativeAsset.Decimals != 9 {
		return errors.New("genesis native asset must be UMIQ with 9 decimals")
	}
	if (d.Protocol.MaxBlockBytes == 0) != (d.Protocol.MaxBlockExecutionUnits == 0) {
		return errors.New("genesis block limits must define both max_block_bytes and max_block_eu")
	}
	if d.Protocol.MaxBlockBytes > 0 && d.Protocol.MaxBlockBytes <= 2048 {
		return errors.New("genesis max_block_bytes is too small")
	}
	if d.Protocol.MaxTxTTLBlocks == 0 {
		return errors.New("genesis max_tx_ttl_blocks is required")
	}
	requiredFormat := "tx/v3"
	if d.Consensus != nil && d.Consensus.HybridSignatures {
		requiredFormat = "tx/v4"
		if d.Protocol.MaxBlockBytes < d.Consensus.Governance.HybridRotationBlockBytes() || d.Protocol.MaxBlockExecutionUnits < 100_000 {
			return errors.New("hybrid genesis block limits must fit a validator rotation")
		}
	}
	if d.Protocol.TransactionFormat != requiredFormat || d.Protocol.ConsensusFormat != "consensus/v2" || d.Protocol.AccountSchema != "account-id/v1" {
		return errors.New("unsupported genesis protocol format")
	}
	declared, err := strconv.ParseUint(d.NativeAsset.TotalSupply, 10, 64)
	if err != nil || declared == 0 {
		return errors.New("invalid genesis total_supply")
	}
	if d.Consensus != nil && d.Consensus.Staking != nil && declared > d.Consensus.Staking.MaxSupplyNano {
		return errors.New("genesis supply exceeds staking policy cap")
	}
	if d.Consensus != nil && d.Consensus.Staking != nil && declared != d.Consensus.Staking.MaxSupplyNano-d.Consensus.Staking.RewardBudgetNano {
		return errors.New("genesis supply does not preserve the approved staking reward budget")
	}
	var sum uint64
	for _, allocation := range d.NativeAsset.Allocations {
		_, decodeErr := core.ParseAddress(allocation.Address)
		amount, amountErr := strconv.ParseUint(allocation.Amount, 10, 64)
		if decodeErr != nil || amountErr != nil || amount == 0 || allocation.Role == "" {
			return fmt.Errorf("invalid genesis allocation for %q", allocation.Address)
		}
		var carry uint64
		sum, carry = bits.Add64(sum, amount, 0)
		if carry != 0 {
			return state.ErrBalanceOverflow
		}
	}
	if sum != declared {
		return fmt.Errorf("genesis supply mismatch: allocations=%d declared=%d", sum, declared)
	}
	return nil
}

func (d Document) Apply(store *state.Store) error {
	if err := d.Validate(); err != nil {
		return err
	}
	allocations := make([]state.GenesisAllocation, 0, len(d.NativeAsset.Allocations))
	for _, entry := range d.NativeAsset.Allocations {
		account, _ := core.ParseAddress(entry.Address)
		amount, _ := strconv.ParseUint(entry.Amount, 10, 64)
		allocations = append(allocations, state.GenesisAllocation{Owner: account.Binary(), Amount: amount})
	}
	if err := store.InitializeUMIQ(allocations); err != nil {
		return err
	}
	if d.Consensus != nil && d.Consensus.Staking != nil {
		if err := store.InitializeStaking(*d.Consensus.Staking); err != nil {
			return err
		}
	}
	return store.CheckSupplyInvariant()
}
