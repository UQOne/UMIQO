package apps

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/logix"
	"github.com/UQOne/UMIQO/pkg/logix/uvm"
)

const Registry = "UMIQOLogix"

type Record struct {
	Source  string         `json:"source"`
	Owner   string         `json:"owner"`
	Program *Program       `json:"-"`
	Legacy  *uvm.Program   `json:"-"`
	Address core.AccountID `json:"-"`
	Digest  [32]byte       `json:"-"`
}

func ID(a core.AccountID) string {
	return "L" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(a.Value[:])
}
func (r Record) Name() string {
	if r.Program != nil {
		return r.Program.Contract
	}
	return r.Legacy.ABI.Contract
}
func NewRecord(owner []byte, src string) (Record, error) {
	var r Record
	account, err := core.ParseAccountID(owner)
	if err != nil || account.Kind != core.AccountUser {
		return r, errors.New("invalid deployment signer")
	}
	if len(src) == 0 || len(src) > MaxSource || !utf8.ValidString(src) {
		return r, errors.New("invalid source length or encoding")
	}
	var name string
	if strings.HasPrefix(src, Header+"\n") || strings.HasPrefix(src, Header+"\r\n") {
		p, err := Compile(src)
		if err != nil {
			return r, err
		}
		r.Program = p
		name = p.Contract
	} else {
		p, err := logix.Compile(src)
		if err != nil {
			return r, err
		}
		if len(p.Functions) == 0 {
			return r, errors.New("contract has no methods")
		}
		name = p.Contract
		r.Legacy = &p
	}
	if !identifier.MatchString(name) {
		return r, errors.New("deployment name must be an ASCII identifier of at most 64 characters")
	}
	digest := sha256.New()
	digest.Write([]byte("UMIQO_LOGIX_INSTANCE_V1\x00"))
	digest.Write(owner)
	digest.Write([]byte(name))
	r.Address.Kind = core.AccountContract
	copy(r.Address.Value[:], digest.Sum(nil))
	if r.Legacy != nil {
		r.Legacy.Contract = ID(r.Address)
	}
	r.Owner = hex.EncodeToString(owner)
	r.Source = src
	r.Digest = sha256.Sum256([]byte(src))
	return r, nil
}

func Pack(src string) []int64 {
	b := []byte(src)
	out := []int64{int64(len(b))}
	for len(b) > 0 {
		var chunk [8]byte
		n := copy(chunk[2:], b)
		out = append(out, int64(binary.BigEndian.Uint64(chunk[:])))
		b = b[n:]
	}
	return out
}
func Unpack(words []int64) (string, error) {
	if len(words) < 2 || words[0] <= 0 || words[0] > MaxSource || int64(len(words)-1) != (words[0]+5)/6 {
		return "", errors.New("invalid Logix source frame")
	}
	b := make([]byte, 0, 6*(len(words)-1))
	for _, v := range words[1:] {
		if v < 0 || v >= 1<<48 {
			return "", errors.New("invalid Logix source word")
		}
		var w [8]byte
		binary.BigEndian.PutUint64(w[:], uint64(v))
		b = append(b, w[2:]...)
	}
	n := int(words[0])
	if !bytes.Equal(b[n:], make([]byte, len(b)-n)) {
		return "", errors.New("noncanonical Logix padding")
	}
	return string(b[:n]), nil
}
func AddressWords(a core.AccountID) []int64 {
	out := []int64{int64(a.Kind)}
	for i := 0; i < 32; i += 4 {
		out = append(out, int64(binary.BigEndian.Uint32(a.Value[i:i+4])))
	}
	return out
}
func FromWords(w []int64) (core.AccountID, error) {
	var a core.AccountID
	if len(w) != 9 || w[0] < 0 || w[0] > 2 {
		return a, errors.New("invalid address words")
	}
	a.Kind = core.AccountKind(w[0])
	for i, v := range w[1:] {
		if v < 0 || v > 1<<32-1 {
			return a, fmt.Errorf("invalid uint32 address word")
		}
		binary.BigEndian.PutUint32(a.Value[i*4:], uint32(v))
	}
	return a, a.Validate()
}
