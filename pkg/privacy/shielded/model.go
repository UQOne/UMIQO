package shielded

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/mimc"
)

const TreeDepth = 32
const (
	domainOwner         = 101
	domainNote          = 102
	domainNullifier     = 103
	domainTree          = 104
	domainAuthorization = 105
)

type Field [32]byte

func (f Field) IsCanonical() bool { return f.valid() }

func (f Field) valid() bool {
	var e fr.Element
	return e.SetBytesCanonical(f[:]) == nil
}
func (f Field) integer() *big.Int { return new(big.Int).SetBytes(f[:]) }
func scalar(n uint64) Field       { var f Field; binary.BigEndian.PutUint64(f[24:], n); return f }
func randomField() (Field, error) {
	n, err := rand.Int(rand.Reader, fr.Modulus())
	if err != nil {
		return Field{}, err
	}
	if n.Sign() == 0 {
		return randomField()
	}
	var f Field
	n.FillBytes(f[:])
	return f, nil
}
func hash(domain uint64, values ...Field) Field {
	h := mimc.NewFieldHasher()
	var e fr.Element
	e.SetUint64(domain)
	h.WriteElement(e)
	for _, v := range values {
		e.SetBytes(v[:])
		h.WriteElement(e)
	}
	result := h.SumElement()
	return Field(result.Bytes())
}
func split(value [32]byte) [2]Field {
	var out [2]Field
	copy(out[0][16:], value[:16])
	copy(out[1][16:], value[16:])
	return out
}

type SpendingKey struct{ secret Field }

func NewSpendingKey() (SpendingKey, error) { f, err := randomField(); return SpendingKey{f}, err }
func (k SpendingKey) Owner() Field         { return hash(domainOwner, k.secret) }

type Note struct {
	Owner      Field
	Value      uint64
	Randomness Field
}

func NewNote(owner Field, value uint64) (Note, error) {
	if !owner.valid() || owner == (Field{}) {
		return Note{}, errors.New("invalid note owner")
	}
	r, err := randomField()
	return Note{Owner: owner, Value: value, Randomness: r}, err
}
func (n Note) Commitment(context [32]byte) Field {
	c := split(context)
	return hash(domainNote, c[0], c[1], n.Owner, scalar(n.Value), n.Randomness)
}
func (n Note) nullifier(context [32]byte, key SpendingKey) Field {
	c := split(context)
	return hash(domainNullifier, c[0], c[1], key.secret, n.Randomness)
}

type Statement struct {
	Context       [32]byte
	Binding       [32]byte
	Anchor        Field
	ValueIn       uint64
	ValueOut      uint64
	Nullifiers    [2]Field
	Commitments   [2]Field
	Authorization Field
}
type Input struct {
	Note    Note
	Index   uint32
	Path    [TreeDepth]Field
	Enabled bool
}
type Witness struct {
	Key     SpendingKey
	Inputs  [2]Input
	Outputs [2]Note
}

func (s Statement) Validate() error {
	if s.Context == ([32]byte{}) || s.Binding == ([32]byte{}) {
		return errors.New("missing context or transaction binding")
	}
	fields := []Field{s.Anchor, s.Authorization, s.Nullifiers[0], s.Nullifiers[1], s.Commitments[0], s.Commitments[1]}
	for _, f := range fields {
		if !f.valid() {
			return errors.New("noncanonical field encoding")
		}
	}
	if s.Anchor == (Field{}) || s.Authorization == (Field{}) || s.Commitments[0] == (Field{}) || s.Commitments[1] == (Field{}) {
		return errors.New("missing public input")
	}
	if s.Commitments[0] == s.Commitments[1] {
		return errors.New("duplicate output commitment")
	}
	if s.Nullifiers[0] != (Field{}) && s.Nullifiers[0] == s.Nullifiers[1] {
		return errors.New("duplicate input nullifier")
	}
	if s.ValueIn != 0 && s.ValueOut != 0 {
		return errors.New("mixed shield and unshield not supported")
	}
	return nil
}

func BuildStatement(context, binding [32]byte, anchor Field, valueIn, valueOut uint64, w Witness) (Statement, error) {
	s := Statement{Context: context, Binding: binding, Anchor: anchor, ValueIn: valueIn, ValueOut: valueOut}
	for i, in := range w.Inputs {
		if in.Enabled {
			s.Nullifiers[i] = in.Note.nullifier(context, w.Key)
		}
	}
	for i, note := range w.Outputs {
		s.Commitments[i] = note.Commitment(context)
	}
	c, b := split(context), split(binding)
	s.Authorization = hash(domainAuthorization, c[0], c[1], b[0], b[1], w.Key.secret, w.Outputs[0].Randomness)
	return s, s.Validate()
}
