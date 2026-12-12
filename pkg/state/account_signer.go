package state

import (
	"encoding/hex"
	"errors"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

func (s *Store) AccountSigner(owner []byte) []byte {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.accountSignerLocked(owner)
}

func (s *Store) accountSignerLocked(owner []byte) []byte {
	if len(s.accountBindings) == 0 {
		return nil
	}
	encoded, ok := s.accountBindings[hex.EncodeToString(owner)]
	if !ok {
		return nil
	}
	id, _ := hex.DecodeString(encoded)
	return id
}

func (s *Store) TransferSigningPolicy(txs []core.Transaction) (SignatureMode, [][]byte) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	mode := s.signatureModeLocked()
	if len(s.accountBindings) == 0 {
		return mode, nil
	}
	bindings := make([][]byte, len(txs))
	for i := range txs {
		bindings[i] = s.accountSignerLocked(txs[i].SenderAccountID)
	}
	return mode, bindings
}

func (s *Store) EnrollAccount(signer []byte) error {
	if !signing.IsMigratedAccount(signer) {
		return errors.New("migrated account identity required")
	}
	id, err := core.UserAccountID(signer)
	if err != nil {
		return err
	}
	owner := hex.EncodeToString(id.Binary())
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.accountBindings[owner]; ok {
		return errors.New("account already enrolled")
	}
	s.accountBindings[owner] = hex.EncodeToString(signer)
	s.index.put(keyBinding, []byte(owner), []byte(s.accountBindings[owner]))
	return nil
}
