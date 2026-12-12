package state

import "github.com/UQOne/UMIQO/pkg/privacy/shielded"

func (s *Store) PrivacyTreeIndex() shielded.Tree {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.shieldedTree.Clone()
}
