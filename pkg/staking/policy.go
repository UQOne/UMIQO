package staking

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/bits"

	"github.com/UQOne/UMIQO/pkg/core"
)

const (
	Factory              = "umiqo.staking.v1"
	CreationFee          = uint64(200_000) * core.NanoUMIQPerUMIQ
	CreateExecutionUnits = uint64(1000)
	MaxStructures        = uint64(1<<31 - 1)
	InitialSupply        = uint64(16_505_000) * core.NanoUMIQPerUMIQ
	MaxSupply            = uint64(330_100_000) * core.NanoUMIQPerUMIQ
	RewardBudget         = MaxSupply - InitialSupply
	DepositFeeBPS        = uint64(1000)
)

type Policy struct {
	Version          uint32 `json:"version"`
	ActivationHeight uint64 `json:"activation_height"`
	FeeRecipient     string `json:"fee_recipient"`
	MaxSupplyNano    uint64 `json:"max_supply_nano,string"`
	RewardBudgetNano uint64 `json:"reward_budget_nano,string"`
	DepositFeeBPS    uint64 `json:"deposit_fee_bps,omitempty"`
}

func (p Policy) Validate() error {
	if p.Version != 1 || p.ActivationHeight == 0 || p.MaxSupplyNano != MaxSupply || p.RewardBudgetNano != RewardBudget {
		return errors.New("invalid staking factory version, activation or supply cap")
	}
	if p.DepositFeeBPS != 0 && p.DepositFeeBPS != DepositFeeBPS {
		return errors.New("unsupported staking deposit fee")
	}
	id, err := core.ParseAddress(p.FeeRecipient)
	if err != nil || id.Kind != core.AccountUser {
		return errors.New("staking factory requires an explicit UMIQO creator user address")
	}
	return nil
}

func (p Policy) Hash() core.Hash {
	raw, _ := json.Marshal(p)
	return sha256.Sum256(append([]byte("UMIQO_STAKING_FACTORY_POLICY_V1\x00"), raw...))
}

type Tier struct {
	Minimum uint64 `json:"minimum_nano,string"`
	Rate    uint64 `json:"monthly_rate_bps"`
}

func FiveTiers() [5]Tier {
	const million = 1_000_000 * core.NanoUMIQPerUMIQ
	return [5]Tier{{0, 1000}, {5 * million, 1500}, {10 * million, 2000}, {30 * million, 2500}, {100 * million, 3000}}
}
func MonthlyRateBPS(stake uint64) uint64 {
	tiers := FiveTiers()
	for i := len(tiers) - 1; i > 0; i-- {
		if stake >= tiers[i].Minimum {
			return tiers[i].Rate
		}
	}
	return tiers[0].Rate
}

func HistoricalRateBPS(stake uint64) uint64 {
	switch {
	case stake >= 24_000_000*core.NanoUMIQPerUMIQ:
		return 4000
	case stake >= 18_000_000*core.NanoUMIQPerUMIQ:
		return 3500
	case stake >= 12_000_000*core.NanoUMIQPerUMIQ:
		return 3000
	case stake >= 9_000_000*core.NanoUMIQPerUMIQ:
		return 2500
	case stake >= 6_000_000*core.NanoUMIQPerUMIQ:
		return 2000
	case stake >= 3_301_000*core.NanoUMIQPerUMIQ:
		return 1500
	default:
		return 1000
	}
}

func QuoteMonthlyReward(stake, allocatedBudget uint64) uint64 {
	hi, lo := bits.Mul64(stake, MonthlyRateBPS(stake))
	q, _ := bits.Div64(hi, lo, 10_000)
	return min(q, allocatedBudget)
}

type Structure struct {
	Index         uint64         `json:"index"`
	ID            core.Hash      `json:"id"`
	Chain         core.Hash      `json:"chain"`
	Owner         core.AccountID `json:"owner"`
	CreatorNonce  uint64         `json:"creator_nonce"`
	CreatedHeight uint64         `json:"created_height"`
	Code          string         `json:"code,omitempty"`
	FeeAddress    core.AccountID `json:"fee_address,omitzero"`
}

func ValidStructureCode(code string) bool {
	return core.ValidStakeCode(code)
}

func DecodeStructureCode(arg int64) (string, error) {
	code := string([]byte{byte(arg >> 16), byte(arg >> 8), byte(arg)})
	if arg < 0 || arg > 0xffffff || !ValidStructureCode(code) {
		return "", errors.New("structure code requires three lowercase ASCII letters")
	}
	return code, nil
}

func StructureID(chain core.Hash, owner core.AccountID, nonce uint64) core.Hash {
	h := sha256.New()
	h.Write([]byte("UMIQO_STAKING_STRUCTURE_V1\x00"))
	h.Write(chain[:])
	h.Write(owner.Binary())
	var word [8]byte
	binary.BigEndian.PutUint64(word[:], nonce)
	h.Write(word[:])
	var out core.Hash
	copy(out[:], h.Sum(nil))
	return out
}

func (s Structure) Validate() error {
	if s.FeeAddress != (core.AccountID{}) && (s.FeeAddress == s.Owner || s.FeeAddress.Kind != core.AccountUser || s.FeeAddress.Validate() != nil) {
		return errors.New("invalid structure fee override")
	}
	if s.Index == 0 || s.Chain == (core.Hash{}) || s.CreatedHeight == 0 || s.Owner.Kind != core.AccountUser || s.Owner.Validate() != nil || s.ID != StructureID(s.Chain, s.Owner, s.CreatorNonce) || (s.Code != "" && !ValidStructureCode(s.Code)) {
		return errors.New("invalid staking structure record")
	}
	return nil
}

func AppendRoot(previous core.Hash, s Structure) core.Hash {
	s.FeeAddress = core.AccountID{}
	raw, _ := json.Marshal(s)
	h := sha256.New()
	h.Write([]byte("UMIQO_STAKING_REGISTRY_V1\x00"))
	h.Write(previous[:])
	h.Write(raw)
	var out core.Hash
	copy(out[:], h.Sum(nil))
	return out
}
