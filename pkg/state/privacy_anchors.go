package state

import (
	"errors"

	"github.com/UQOne/UMIQO/pkg/privacy/shielded"
)

const MaxPrivacyAnchorBlocks = uint64(4096)

type PrivacyAnchorPolicy struct{ Transitions, Blocks, Activation uint64 }

type PrivacyAnchor struct {
	Height uint64 `json:"height"`
	Count  uint64 `json:"count"`
	root   shielded.Field
}

func validateAnchorShape(anchors []PrivacyAnchor, count uint64) error {
	if uint64(len(anchors)) > MaxPrivacyAnchorBlocks {
		return errors.New("oversized privacy anchor history")
	}
	for i, a := range anchors {
		if a.Count > count || a.Count%2 != 0 || a.Height == ^uint64(0) {
			return errors.New("invalid anchor checkpoint")
		}
		if i > 0 && (a.Height != anchors[i-1].Height+1 || a.Count < anchors[i-1].Count) {
			return errors.New("unordered anchor checkpoints")
		}
	}
	if len(anchors) > 0 && anchors[len(anchors)-1].Count != count {
		return errors.New("anchor checkpoint does not cover note state")
	}
	return nil
}
func (s *Store) acceptPrivacyAnchorLocked(anchor shielded.Field, height uint64, p PrivacyAnchorPolicy) bool {
	if p.Blocks == 0 {
		return len(s.privacyAnchors) == 0 && s.shieldedTree.AcceptAnchor(anchor, p.Transitions)
	}
	if p.Blocks > MaxPrivacyAnchorBlocks || p.Transitions != 0 || p.Activation == 0 || height < p.Activation {
		return false
	}
	if len(s.privacyAnchors) == 0 {
		return height == p.Activation && s.shieldedTree.Root() == anchor
	}
	for _, a := range s.privacyAnchors {
		if a.Height < height && height-a.Height <= p.Blocks && a.root == anchor {
			return true
		}
	}
	return false
}

func (s *Store) BeginPrivacyBlock(height uint64, p PrivacyAnchorPolicy) error {
	if p.Blocks == 0 || height < p.Activation {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.Blocks > MaxPrivacyAnchorBlocks || p.Transitions != 0 || p.Activation == 0 {
		return errors.New("invalid block anchor policy")
	}
	if len(s.privacyAnchors) == 0 {
		if height != p.Activation {
			return errors.New("missing privacy anchor history; replay required")
		}
		s.privacyAnchors = []PrivacyAnchor{{Height: height - 1, Count: s.shieldedTree.Count(), root: s.shieldedTree.Root()}}
		s.index.anchor(s.privacyAnchors[0])
	}
	if s.privacyAnchors[len(s.privacyAnchors)-1].Height != height-1 {
		return errors.New("privacy anchor height discontinuity")
	}
	return nil
}
func (s *Store) EndPrivacyBlock(height uint64, p PrivacyAnchorPolicy) error {
	if p.Blocks == 0 || height < p.Activation {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.privacyAnchors) == 0 || s.privacyAnchors[len(s.privacyAnchors)-1].Height != height-1 {
		return errors.New("privacy block was not initialized")
	}
	s.privacyAnchors = append(s.privacyAnchors, PrivacyAnchor{Height: height, Count: s.shieldedTree.Count(), root: s.shieldedTree.Root()})
	s.index.anchor(s.privacyAnchors[len(s.privacyAnchors)-1])
	if uint64(len(s.privacyAnchors)) > p.Blocks {
		for _, expired := range s.privacyAnchors[:len(s.privacyAnchors)-int(p.Blocks)] {
			s.index.dropAnchor(expired.Height)
		}
		s.privacyAnchors = append([]PrivacyAnchor(nil), s.privacyAnchors[len(s.privacyAnchors)-int(p.Blocks):]...)
	}
	return nil
}
func (s *Store) CheckPrivacyCheckpoint(height uint64, p PrivacyAnchorPolicy) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if p.Blocks == 0 || height < p.Activation {
		if len(s.privacyAnchors) != 0 {
			return errors.New("snapshot requires block anchor protocol")
		}
		return nil
	}
	if len(s.privacyAnchors) == 0 || uint64(len(s.privacyAnchors)) > p.Blocks || s.privacyAnchors[len(s.privacyAnchors)-1].Height != height {
		return errors.New("snapshot privacy checkpoint mismatch; replay required")
	}
	return nil
}
