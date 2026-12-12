package shielded

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

const UnifiedCircuitVersion = "umiqo-unified-coin-ligero-packed"

const DirectCircuitVersion = "umiqo-unified-coin-direct"

func IsUnifiedCircuit(name string) bool {
	return name == UnifiedCircuitVersion || name == DirectCircuitVersion
}

const UnifiedUpgradeVersion = "umiqo-unified-payments"
const unifiedMagic = core.UnifiedPaymentMagic
const disclosedTag = "UQDP"
const descriptorSize = 1725

type ReceiverCard struct {
	Version    int    `json:"v"`
	Chain      string `json:"chain"`
	Address    string `json:"address"`
	Key        []byte `json:"signingKey"`
	Descriptor string `json:"descriptor"`
	Signature  []byte `json:"signature"`
}

func accountAddress(id []byte) (string, error) {
	a, err := core.UserAccountID(id)
	if err != nil {
		return "", err
	}
	return a.Address()
}
func (c ReceiverCard) digest() [32]byte {
	raw, _ := json.Marshal([]any{c.Version, c.Chain, c.Address, base64.StdEncoding.EncodeToString(c.Key), c.Descriptor})
	return sha256.Sum256(append([]byte("UMIQO_RECEIVER_CARD_V2\x00"), raw...))
}
func (c ReceiverCard) Verify(chain [32]byte) (Field, error) {
	var zero Field
	if c.Version != 2 || c.Chain != hex.EncodeToString(chain[:]) || !signing.IsHybrid(c.Key) || !signing.ValidAuthority(c.Key) || len(c.Signature) != signing.HybridSignatureSize {
		return zero, errors.New("unified transfers require a chain-bound native hybrid receiver")
	}
	address, err := accountAddress(c.Key)
	if err != nil || address != c.Address {
		return zero, errors.New("receiver identity mismatch")
	}
	owner, _, err := parseHybridAddress(c.Descriptor, chain)
	if err != nil {
		return zero, err
	}
	digest := c.digest()
	if !signing.Verify(c.Key, digest[:], c.Signature) {
		return zero, errors.New("invalid hybrid receiver certificate")
	}
	return owner, nil
}

type Disclosure struct {
	SenderKey   [signing.HybridPublicSize]byte
	SenderOwner Field
	ReceiverKey [signing.HybridPublicSize]byte
	Descriptor  [descriptorSize]byte
	Certificate [signing.HybridSignatureSize]byte
	Signature   [signing.HybridSignatureSize]byte
}
type PublicPayment struct {
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	Amount    string `json:"amount"`
}

func (o Operation) PublicPayment() (PublicPayment, bool) {
	d := o.Disclosure
	if !o.Unified || d == nil || !isDisclosedNote(o.Ciphertexts[0]) {
		return PublicPayment{}, false
	}
	sender, e := accountAddress(d.SenderKey[:])
	recipient, f := accountAddress(d.ReceiverKey[:])
	if e != nil || f != nil {
		return PublicPayment{}, false
	}
	amount := binary.BigEndian.Uint64(o.Ciphertexts[0][36:44])
	if o.PublicPart > ^uint64(0)-amount {
		return PublicPayment{}, false
	}
	return PublicPayment{sender, recipient, strconv.FormatUint(amount+o.PublicPart, 10)}, true
}
func isDisclosedNote(ct []byte) bool {
	return len(ct) == len(disclosedTag)+72 && string(ct[:len(disclosedTag)]) == disclosedTag
}

func publicRandomness(s Statement) Field {
	h := sha256.New()
	h.Write([]byte("UMIQO_PUBLIC_NOTE_V1\x00"))
	h.Write(s.Context[:])
	for _, nf := range s.Nullifiers {
		h.Write(nf[:])
	}
	var r Field
	copy(r[:], h.Sum(nil))
	r[0] = (r[0] & 15) | 16
	return r
}
func (o Operation) publicNote() Note {
	var n Note
	if !isDisclosedNote(o.Ciphertexts[0]) {
		return n
	}
	raw := o.Ciphertexts[0][4:]
	copy(n.Owner[:], raw[:32])
	n.Value = binary.BigEndian.Uint64(raw[32:40])
	copy(n.Randomness[:], raw[40:])
	return n
}
func (o Operation) validateUnified() error {
	s, d := o.Statement, o.Disclosure
	if !o.Unified || s.ValueOut != 0 || !isHybridNote(o.Ciphertexts[1]) || o.MaxExecutionUnits != 100000 {
		return errors.New("unified balance cannot exit to a clear account")
	}
	if s.ValueIn != 0 && (!signing.IsHybrid(o.ShieldKey) || !signing.ValidAuthority(o.ShieldKey)) {
		return errors.New("unified allocation requires a native hybrid signer")
	}
	if d == nil {
		if o.PublicPart != 0 {
			return errors.New("native contribution requires a public payment")
		}
		if !isHybridNote(o.Ciphertexts[0]) {
			return errors.New("non-hybrid confidential output")
		}
		return nil
	}
	if s.ValueIn != 0 || !signing.IsHybrid(d.SenderKey[:]) || !signing.ValidAuthority(d.SenderKey[:]) || !d.SenderOwner.valid() || d.SenderOwner == (Field{}) {
		return errors.New("invalid public payment identity")
	}
	n := o.publicNote()
	if o.PublicPart > 0 && (o.PublicNonce == ^uint64(0) || o.PublicPart > ^uint64(0)-n.Value || d.SenderKey == d.ReceiverKey) {
		return errors.New("invalid native contribution")
	}
	if n.Value == 0 || !n.Owner.valid() || n.Randomness != publicRandomness(s) || n.Commitment(s.Context) != s.Commitments[0] {
		return errors.New("public payment does not open the first commitment")
	}
	address, err := accountAddress(d.ReceiverKey[:])
	if err != nil {
		return err
	}
	card := ReceiverCard{2, hex.EncodeToString(s.Context[:]), address, d.ReceiverKey[:], string(d.Descriptor[:]), d.Certificate[:]}
	owner, err := card.Verify(s.Context)
	if err != nil || owner != n.Owner {
		return errors.New("public payment does not belong to certified recipient")
	}
	if !signing.Verify(d.SenderKey[:], s.Binding[:], d.Signature[:]) {
		return errors.New("invalid public payment authorization")
	}
	return nil
}

func (o Operation) writeDisclosure(b *bytes.Buffer) error {
	if o.Disclosure == nil {
		return b.WriteByte(0)
	}
	if o.PublicPart != 0 {
		b.WriteByte(2)
		if err := binary.Write(b, binary.BigEndian, o.PublicPart); err != nil {
			return err
		}
	} else if err := b.WriteByte(1); err != nil {
		return err
	}
	return binary.Write(b, binary.BigEndian, o.Disclosure)
}
func (o *Operation) readDisclosure(r *bytes.Reader) error {
	tag, err := r.ReadByte()
	if err != nil || tag > 2 {
		return errors.New("invalid disclosure marker")
	}
	if tag == 2 {
		if err := binary.Read(r, binary.BigEndian, &o.PublicPart); err != nil || o.PublicPart == 0 {
			return errors.New("invalid native contribution encoding")
		}
	}
	if tag != 0 {
		o.Disclosure = new(Disclosure)
		return binary.Read(r, binary.BigEndian, o.Disclosure)
	}
	return nil
}

func encodeNotePlaintext(note Note, context [32]byte) ([72]byte, error) {
	var plain [72]byte
	if !note.Owner.valid() || note.Owner == (Field{}) || !note.Randomness.valid() || note.Randomness == (Field{}) || context == ([32]byte{}) {
		return plain, errors.New("invalid note plaintext")
	}
	copy(plain[:32], note.Owner[:])
	binary.BigEndian.PutUint64(plain[32:40], note.Value)
	copy(plain[40:], note.Randomness[:])
	return plain, nil
}

func (v VerifiedOperation) DirectPayout() (uint64, Field, []byte, error) {
	o := v.operation
	if !v.valid || !v.direct || v.bridge != nil || o.Disclosure == nil {
		return 0, Field{}, nil, nil
	}
	n := o.publicNote()
	amount := n.Value
	n.Value = 0
	marker := n.Commitment(o.Statement.Context)
	if amount == 0 || marker == o.Statement.Commitments[0] || marker == o.Statement.Commitments[1] {
		return 0, Field{}, nil, errors.New("invalid public settlement")
	}
	plain, err := encodeNotePlaintext(n, o.Statement.Context)
	if err != nil {
		return 0, Field{}, nil, err
	}
	return amount, marker, append([]byte(disclosedTag), plain[:]...), nil
}
