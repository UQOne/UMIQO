package shielded

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/UQOne/UMIQO/pkg/core/uint128"
)

const BridgeCircuitVersion = "umiqo-staking-bridge-devnet/1"
const (
	BridgeDeposit       uint8 = 1
	BridgeDepositClaim  uint8 = 2
	BridgeWithdraw      uint8 = 3
	BridgeWithdrawClaim uint8 = 4
)

type AssetNote struct {
	Owner      Field
	Value      uint128.Uint
	Randomness Field
}

func NewAssetNote(owner Field, value uint128.Uint) (AssetNote, error) {
	n, e := NewNote(owner, 0)
	return AssetNote{n.Owner, value, n.Randomness}, e
}
func (n AssetNote) Commitment(context [32]byte) Field {
	c := split(context)
	var value Field
	v := n.Value.Bytes()
	copy(value[16:], v[:])
	return hash(domainNote, c[0], c[1], n.Owner, value, n.Randomness)
}
func (n AssetNote) nullifier(context [32]byte, k SpendingKey) Field {
	return (Note{Owner: n.Owner, Randomness: n.Randomness}).nullifier(context, k)
}
func CoinAsset(n Note) AssetNote { return AssetNote{n.Owner, uint128.From64(n.Value), n.Randomness} }
func PositionContext(chain, structure [32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("UMIQO_STAKE_POSITION_V1\x00"))
	h.Write(chain[:])
	h.Write(structure[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
func TicketContext(chain, ticket [32]byte, kind uint8) [32]byte {
	h := sha256.New()
	h.Write([]byte("UMIQO_STAKE_TICKET_V1\x00"))
	h.Write(chain[:])
	h.Write(ticket[:])
	h.Write([]byte{kind})
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

type BridgeStatement struct {
	InputContext, OutputContext, Binding [32]byte
	Anchor                               Field
	Burn, Mint                           uint128.Uint
	Nullifiers, Commitments              [2]Field
	Authorization                        Field
}
type AssetInput struct {
	Note    AssetNote
	Index   uint32
	Path    [TreeDepth]Field
	Enabled bool
}
type BridgeWitness struct {
	Key     SpendingKey
	Inputs  [2]AssetInput
	Outputs [2]AssetNote
}

func (s BridgeStatement) Validate() error {
	if s.OutputContext == ([32]byte{}) || s.InputContext == s.OutputContext || s.Burn.IsZero() || s.Mint.IsZero() {
		return errors.New("invalid bridge asset conversion")
	}
	if s.Nullifiers == ([2]Field{}) {
		return errors.New("bridge must spend a note")
	}
	return (Statement{Context: s.InputContext, Binding: s.Binding, Anchor: s.Anchor, Nullifiers: s.Nullifiers, Commitments: s.Commitments, Authorization: s.Authorization}).Validate()
}
func BuildBridgeStatement(s BridgeStatement, w BridgeWitness) (BridgeStatement, error) {
	for i, in := range w.Inputs {
		if in.Enabled {
			s.Nullifiers[i] = in.Note.nullifier(s.InputContext, w.Key)
		} else {
			s.Nullifiers[i] = Field{}
		}
	}
	s.Commitments[0] = w.Outputs[0].Commitment(s.InputContext)
	s.Commitments[1] = w.Outputs[1].Commitment(s.OutputContext)
	c, b := split(s.InputContext), split(s.Binding)
	s.Authorization = hash(domainAuthorization, c[0], c[1], b[0], b[1], w.Key.secret, w.Outputs[0].Randomness)
	return s, s.Validate()
}

type BridgeOperation struct {
	Chain                               [32]byte
	Action                              uint8
	Structure                           uint64
	StructureID, TicketID               [32]byte
	TicketIndex                         uint64
	ValidUntilHeight, MaxExecutionUnits uint64
	Statement                           BridgeStatement
	Ciphertexts                         [2][]byte
}

func (o BridgeOperation) clone() BridgeOperation {
	for i := range o.Ciphertexts {
		o.Ciphertexts[i] = append([]byte(nil), o.Ciphertexts[i]...)
	}
	return o
}
func (o BridgeOperation) binding() [32]byte {
	h := sha256.New()
	h.Write([]byte("UMIQO_STAKE_BRIDGE_OPERATION_V1\x00"))
	h.Write(o.Chain[:])
	h.Write([]byte{o.Action})
	h.Write(o.StructureID[:])
	h.Write(o.TicketID[:])
	for _, v := range []uint64{o.Structure, o.TicketIndex, o.ValidUntilHeight, o.MaxExecutionUnits} {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], v)
		h.Write(b[:])
	}
	s := o.Statement
	h.Write(s.InputContext[:])
	h.Write(s.OutputContext[:])
	h.Write(s.Anchor[:])
	for _, v := range []uint128.Uint{s.Burn, s.Mint} {
		b := v.Bytes()
		h.Write(b[:])
	}
	for _, f := range s.Nullifiers {
		h.Write(f[:])
	}
	for _, f := range s.Commitments {
		h.Write(f[:])
	}
	for _, ct := range o.Ciphertexts {
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(len(ct)))
		h.Write(b[:])
		h.Write(ct)
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}
func PrepareBridge(o BridgeOperation, w BridgeWitness) (BridgeOperation, error) {
	o = o.clone()
	o.Statement.Binding = [32]byte{1}
	s, e := BuildBridgeStatement(o.Statement, w)
	if e != nil {
		return BridgeOperation{}, e
	}
	o.Statement = s
	o.Statement.Binding = o.binding()
	o.Statement, e = BuildBridgeStatement(o.Statement, w)
	return o, e
}
func (o BridgeOperation) Validate(height uint64) error {
	if o.Chain == ([32]byte{}) || o.Structure == 0 || o.StructureID == ([32]byte{}) || o.TicketID == ([32]byte{}) || height == 0 || height > o.ValidUntilHeight || o.MaxExecutionUnits != 100000 {
		return errors.New("invalid bridge envelope")
	}
	for _, ct := range o.Ciphertexts {
		if len(ct) == 0 || len(ct) > MaxCiphertextBytes {
			return errors.New("invalid bridge encrypted output")
		}
	}
	if err := o.Statement.Validate(); err != nil {
		return err
	}
	if o.Statement.Binding != o.binding() {
		return errors.New("bridge binding mismatch")
	}
	var from, to [32]byte
	one := uint128.From64(1)
	switch o.Action {
	case BridgeDeposit:
		from = o.Chain
		to = TicketContext(o.Chain, o.TicketID, BridgeDeposit)
		if o.TicketIndex != 0 || o.Statement.Mint != one {
			return errors.New("invalid deposit ticket")
		}
	case BridgeDepositClaim:
		from = TicketContext(o.Chain, o.TicketID, BridgeDeposit)
		to = PositionContext(o.Chain, o.StructureID)
		if o.TicketIndex == 0 || o.Statement.Burn != one {
			return errors.New("invalid deposit redemption")
		}
	case BridgeWithdraw:
		from = PositionContext(o.Chain, o.StructureID)
		to = TicketContext(o.Chain, o.TicketID, BridgeWithdraw)
		if o.TicketIndex != 0 || o.Statement.Mint != one {
			return errors.New("invalid withdrawal ticket")
		}
	case BridgeWithdrawClaim:
		from = TicketContext(o.Chain, o.TicketID, BridgeWithdraw)
		to = o.Chain
		if o.TicketIndex == 0 || o.Statement.Burn != one {
			return errors.New("invalid withdrawal redemption")
		}
	default:
		return errors.New("unknown bridge action")
	}
	if o.Statement.InputContext != from || o.Statement.OutputContext != to {
		return errors.New("bridge context mismatch")
	}
	return nil
}
