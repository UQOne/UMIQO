package state

import "encoding/hex"

type nativeAccountKeys struct{ nonce, balance string }

type TransferAccounts struct{ keys map[string]nativeAccountKeys }

func (a *TransferAccounts) account(raw []byte) (nativeAccountKeys, error) {
	if keys, ok := a.keys[string(raw)]; ok {
		return keys, nil
	}
	canonical, err := canonicalAccountBytes(raw)
	if err != nil {
		return nativeAccountKeys{}, err
	}
	keys := nativeAccountKeys{nonce: string(canonical), balance: hex.EncodeToString(canonical)}
	if len(a.keys) < 1024 {
		if a.keys == nil {
			a.keys = make(map[string]nativeAccountKeys)
		}
		a.keys[string(raw)] = keys
	}
	return keys, nil
}

func (s *Store) ApplyNativeTransfer(accounts *TransferAccounts, from, to []byte, nonce, amount uint64) error {
	sender, err := accounts.account(from)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.nonces[sender.nonce] != nonce {
		return ErrNonce
	}
	recipient, err := accounts.account(to)
	if err != nil {
		return err
	}
	if err := s.transferLocked(sender.balance, recipient.balance, amount); err != nil {
		return err
	}
	s.putNonce(sender.nonce, s.nonces[sender.nonce]+1)
	return nil
}
