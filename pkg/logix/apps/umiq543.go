package apps

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/UQOne/UMIQO/pkg/core"
)

const UMIQ543 = "UMIQ-543"
const legacy543SHA256 = "ec8cb28fca3ec914a69833dd97ea3d5fe45e15ef720c10f4a10ea46d5a95657f"

//go:embed standards/UMIQ543.logix
var reference543 string

func IsUMIQ543(r Record) bool {
	if r.Program == nil || !identifier.MatchString(r.Program.Contract) {
		return false
	}
	source := strings.ReplaceAll(r.Source, "\r\n", "\n")
	body, ok := strings.CutPrefix(source, Header+"\ncontract "+r.Program.Contract+"\n")
	if !ok {
		return false
	}
	canonical := Header + "\ncontract UMIQ543\n" + body
	if canonical == strings.ReplaceAll(reference543, "\r\n", "\n") {
		return true
	}
	digest := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(digest[:]) == legacy543SHA256
}

type Metadata543 struct {
	SHA256 string    `json:"sha256"`
	URI    string    `json:"uri"`
	Words  [8]uint32 `json:"words"`
}

func NewMetadata543(digest [sha256.Size]byte) Metadata543 {
	cid := append([]byte{1, 0x55, 0x12, 0x20}, digest[:]...)
	m := Metadata543{SHA256: hex.EncodeToString(digest[:]), URI: "ipfs://b" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(cid))}
	for i := range m.Words {
		m.Words[i] = binary.BigEndian.Uint32(digest[i*4:])
	}
	return m
}

type NFT543 struct {
	Standard    string       `json:"standard"`
	Contract    string       `json:"contract"`
	Creator     string       `json:"creator"`
	Initialized bool         `json:"initialized"`
	Collection  *Metadata543 `json:"collection,omitempty"`
	RoyaltyBPS  int64        `json:"royalty_bps"`
	TotalSupply int64        `json:"total_supply,string"`
	TotalMinted int64        `json:"total_minted,string"`
	TokenID     int64        `json:"token_id,string,omitempty"`
	Status      string       `json:"status,omitempty"`
	Metadata    *Metadata543 `json:"metadata,omitempty"`
	Owner       string       `json:"owner,omitempty"`
	Approved    string       `json:"approved,omitempty"`
}

var ErrNotUMIQ543 = errors.New("unknown UMIQ-543 reference collection")

func ReadUMIQ543(st State, contract string, id int64) (NFT543, error) {
	var out NFT543
	rec, ok := st.App(contract)
	if !ok || !IsUMIQ543(rec) || id < 0 {
		return out, ErrNotUMIQ543
	}
	raw, err := hex.DecodeString(rec.Owner)
	if err != nil {
		return out, err
	}
	creator, err := core.ParseAccountID(raw)
	if err != nil {
		return out, err
	}
	out.Creator, err = creator.Address()
	if err != nil {
		return out, err
	}
	out.Standard, out.Contract, out.TokenID = UMIQ543, contract, id
	f := frame{rec: rec, r: &run{state: st, limit: 2048}}
	field := func(op, name string, keys ...int64) val {
		if err != nil {
			return val{}
		}
		args := []Expr{{Op: "name", Text: name}}
		for _, k := range keys {
			args = append(args, Expr{Op: "int", Number: k})
		}
		var v val
		v, err = f.eval(Expr{Op: op, Args: args})
		return v
	}
	metadata := func(token int64) *Metadata543 {
		var digest [32]byte
		for i := int64(0); i < 8; i++ {
			word := field("get", "metadata", token, i).n
			if err != nil {
				return nil
			}
			if word < 0 || word > 1<<32-1 {
				err = errors.New("invalid metadata word")
				return nil
			}
			binary.BigEndian.PutUint32(digest[i*4:], uint32(word))
		}
		m := NewMetadata543(digest)
		return &m
	}
	out.Initialized = field("get", "ready").n == 1
	if out.Initialized {
		out.Collection = metadata(0)
		out.TotalMinted = field("get", "minted").n
		out.TotalSupply = field("get", "supply").n
		out.RoyaltyBPS = field("get", "bps").n
	}
	if id == 0 || err != nil {
		return out, err
	}
	switch field("get", "state", id).n {
	case 0:
		out.Status = "unissued"
	case 1:
		out.Status = "active"
		out.Metadata = metadata(id)
		holder := field("getAddress", "holder", id)
		if err != nil {
			return out, err
		}
		out.Owner, err = holder.addr.Address()
		if field("get", "approved", id).n == 1 {
			operator := field("getAddress", "delegate", id)
			if err != nil {
				return out, err
			}
			out.Approved, err = operator.addr.Address()
		}
	case 2:
		out.Status = "burned"
		out.Metadata = metadata(id)
	default:
		return out, errors.New("invalid UMIQ-543 token state")
	}
	return out, err
}
