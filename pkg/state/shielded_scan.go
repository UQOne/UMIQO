package state

import (
	"errors"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/state/persistent"
)

var ErrPrivacyCheckpoint = errors.New("privacy scan checkpoint changed; restart scan")

type EncryptedOutput struct {
	Index      uint64 `json:"index"`
	Commitment string `json:"commitment"`
	Ciphertext []byte `json:"ciphertext"`
}

type PrivacyScanPage struct {
	StateRoot      string            `json:"state_root"`
	Anchor         string            `json:"anchor"`
	Outputs        []EncryptedOutput `json:"outputs"`
	Nullifiers     []string          `json:"nullifiers"`
	OutputCount    uint64            `json:"output_count"`
	NullifierCount uint64            `json:"nullifier_count"`
	NextOutput     uint64            `json:"next_output_cursor"`
	NextNullifier  uint64            `json:"next_nullifier_cursor"`
}

func (s *Store) PrivacyScan(expected core.Hash, outputCursor, nullifierCursor uint64, limit int) (PrivacyScanPage, error) {
	v, err := s.CapturePrivacyScan(expected)
	if err != nil {
		return PrivacyScanPage{}, err
	}
	return v.Page(outputCursor, nullifierCursor, limit)
}

type PrivacyScanView struct {
	root        core.Hash
	anchor      core.Hash
	tree        *sharedPrivacyTree
	ciphertexts persistent.Vector[[]byte]
	nullifiers  persistent.Set
}

func (s *Store) CapturePrivacyScan(expected core.Hash) (*PrivacyScanView, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.rootLocked() != expected {
		return nil, ErrPrivacyCheckpoint
	}
	if int(s.shieldedTree.Count()) != s.shieldedCiphertexts.Len() {
		return nil, errors.New("encrypted output history unavailable")
	}
	anchor, err := s.shieldedAnchorLocked()
	if err != nil {
		return nil, err
	}
	s.shieldedTree.frozen.Store(true)
	return &PrivacyScanView{expected, core.Hash(anchor), s.shieldedTree, s.shieldedCiphertexts.Clone(), s.shieldedNullifiers}, nil
}

func (v *PrivacyScanView) Page(outputCursor, nullifierCursor uint64, limit int) (PrivacyScanPage, error) {
	if limit < 1 || limit > 256 {
		return PrivacyScanPage{}, errors.New("scan limit must be 1..256")
	}
	if outputCursor > v.tree.Count() || nullifierCursor > uint64(v.nullifiers.Len()) {
		return PrivacyScanPage{}, errors.New("scan cursor out of range")
	}
	page := PrivacyScanPage{StateRoot: v.root.String(), Anchor: v.anchor.String(), Outputs: []EncryptedOutput{}, Nullifiers: []string{}, OutputCount: v.tree.Count(), NullifierCount: uint64(v.nullifiers.Len()), NextOutput: outputCursor, NextNullifier: nullifierCursor}
	for i := outputCursor; i < page.OutputCount && len(page.Outputs) < limit; i++ {
		page.Outputs = append(page.Outputs, EncryptedOutput{Index: i, Commitment: core.Hash(v.tree.Leaf(int(i))).String(), Ciphertext: append([]byte(nil), v.ciphertexts.Get(int(i))...)})
		page.NextOutput = i + 1
	}
	var position uint64
	v.nullifiers.Range(func(nf [32]byte) {
		if position >= nullifierCursor && len(page.Nullifiers) < limit {
			page.Nullifiers = append(page.Nullifiers, core.Hash(nf).String())
			page.NextNullifier = position + 1
		}
		position++
	})
	return page, nil
}
