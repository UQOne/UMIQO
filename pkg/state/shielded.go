package state

import (
	"encoding/hex"
	"errors"
	"math/bits"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/privacy/shielded"
)

func cloneCiphertexts(in [][]byte) [][]byte {
	out := make([][]byte, len(in))
	for i := range in {
		out[i] = append([]byte(nil), in[i]...)
	}
	return out
}

func (s *Store) HasShieldedState() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.privacyAnchors) != 0 || s.shieldedTree.Count() != 0 || s.shieldedNullifiers.Len() != 0 || s.shieldedPool != 0
}

func (s *Store) ShieldedAnchor() (shielded.Field, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.shieldedAnchorLocked()
}
func (s *Store) shieldedAnchorLocked() (shielded.Field, error) {
	return s.shieldedTree.Root(), nil
}

func (s *Store) validateShieldedSnapshot() error {
	if s.shieldedCiphertexts.Len() != 0 && s.shieldedCiphertexts.Len() != int(s.shieldedTree.Count()) {
		return errors.New("incomplete shielded ciphertext index")
	}
	for i := 0; i < s.shieldedCiphertexts.Len(); i++ {
		ciphertext := s.shieldedCiphertexts.Get(i)
		if len(ciphertext) == 0 || len(ciphertext) > shielded.MaxCiphertextBytes {
			return errors.New("invalid shielded ciphertext snapshot")
		}
	}
	if s.shieldedNullifiers.Len() > int(s.shieldedTree.Count()) {
		return errors.New("more spent notes than commitments")
	}
	var nullifierErr error
	s.shieldedNullifiers.Range(func(nf [32]byte) {
		if !shielded.Field(nf).IsCanonical() {
			nullifierErr = errors.New("noncanonical shielded nullifier snapshot")
		}
	})
	if nullifierErr != nil {
		return nullifierErr
	}
	if s.shieldedTree.Count() != 0 {
		_, err := s.shieldedAnchorLocked()
		return err
	}
	return nil
}

func (s *Store) ApplyVerifiedPrivacy(token shielded.VerifiedOperation, context [32]byte, height uint64) error {
	return s.ApplyVerifiedPrivacyWithAnchorWindow(token, context, height, 0)
}

func (s *Store) ApplyVerifiedPrivacyWithAnchorWindow(token shielded.VerifiedOperation, context [32]byte, height, window uint64) error {
	return s.ApplyVerifiedPrivacyWithPolicy(token, context, height, PrivacyAnchorPolicy{Transitions: window})
}
func (s *Store) ApplyVerifiedPrivacyWithPolicy(token shielded.VerifiedOperation, context [32]byte, height uint64, policy PrivacyAnchorPolicy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checkPrivacyLocked(token, context, height, policy, true)
}
func (s *Store) ValidateVerifiedPrivacy(token shielded.VerifiedOperation, context [32]byte, height uint64, policy PrivacyAnchorPolicy) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.checkPrivacyLocked(token, context, height, policy, false)
}
func (s *Store) checkPrivacyLocked(token shielded.VerifiedOperation, context [32]byte, height uint64, policy PrivacyAnchorPolicy, apply bool) error {
	if o, activation, ok := token.Bridge(); ok {
		return s.checkStakingBridgeLocked(o, activation, context, height, policy, apply)
	}
	o, ok := token.Operation()
	if !ok {
		return errors.New("verified privacy operation required")
	}
	statement := o.Statement
	if int(s.shieldedTree.Count()) != s.shieldedCiphertexts.Len() {
		return errors.New("legacy privacy snapshot requires encrypted output recovery")
	}
	if context == ([32]byte{}) || statement.Context != context || height == 0 || o.ValidUntilHeight < height {
		return errors.New("privacy context or expiry mismatch")
	}
	if !s.acceptPrivacyAnchorLocked(statement.Anchor, height, policy) {
		return errors.New("privacy anchor is outside canonical anchor window")
	}

	for _, nf := range statement.Nullifiers {
		if nf == (shielded.Field{}) {
			continue
		}
		if s.shieldedNullifiers.Contains(nf) {
			return ErrNullifierSpent
		}
	}
	payout, marker, opening, err := token.DirectPayout()
	if err != nil {
		return err
	}
	if payout != 0 {
		statement.Commitments[0], o.Ciphertexts[0] = marker, opening
	}
	for _, commitment := range statement.Commitments {
		if s.shieldedTree.Contains(commitment) {
			return errors.New("shielded output already exists")
		}
	}
	if s.shieldedTree.Count()+2 > uint64(1)<<shielded.TreeDepth {
		return errors.New("shielded tree full")
	}
	var nativeFrom, nativeTo NativeBalanceObject
	var nativeNonce string
	pool := s.shieldedPool
	if o.PublicPart != 0 && payout == 0 {
		return errors.New("unverified native contribution")
	}
	if payout != 0 {
		d := o.Disclosure
		if d == nil || !o.Unified || statement.ValueIn != 0 || statement.ValueOut != 0 {
			return errors.New("invalid combined payment")
		}
		if pool < payout {
			return ErrInsufficientBalance
		}
		pool -= payout
		credit, carry := bits.Add64(o.PublicPart, payout, 0)
		if carry != 0 {
			return ErrBalanceOverflow
		}
		recipient, err := core.UserAccountID(d.ReceiverKey[:])
		if err != nil {
			return err
		}
		to := hex.EncodeToString(recipient.Binary())
		nativeTo = s.balances[to]
		if nativeTo.Version == ^uint64(0) || nativeTo.Amount > ^uint64(0)-credit {
			return ErrBalanceOverflow
		}
		nativeTo.Owner, nativeTo.AssetID, nativeTo.Version = to, core.NativeAssetUMIQ, nativeTo.Version+1
		nativeTo.Amount += credit
		if o.PublicPart != 0 {
			sender, err := core.UserAccountID(d.SenderKey[:])
			if err != nil {
				return err
			}
			nativeNonce = string(sender.Binary())
			if s.nonces[nativeNonce] != o.PublicNonce || o.PublicNonce == ^uint64(0) {
				return ErrNonce
			}
			from := hex.EncodeToString(sender.Binary())
			if from == to {
				return errors.New("invalid mixed self transfer")
			}
			nativeFrom = s.balances[from]
			if nativeFrom.Amount < o.PublicPart {
				return ErrInsufficientBalance
			}
			if nativeFrom.Version == ^uint64(0) {
				return ErrBalanceOverflow
			}
			nativeFrom.Owner, nativeFrom.AssetID, nativeFrom.Version = from, core.NativeAssetUMIQ, nativeFrom.Version+1
			nativeFrom.Amount -= o.PublicPart
		}
	}
	var changed NativeBalanceObject
	key := hex.EncodeToString(o.PublicAccount)
	if statement.ValueIn != 0 || statement.ValueOut != 0 {
		if id, err := core.ParseAccountID(o.PublicAccount); err != nil || id.Kind != core.AccountUser {
			return errors.New("public shield balance requires a user account")
		}
		changed = s.balances[key]
		if changed.Version == ^uint64(0) {
			return errors.New("balance version exhausted")
		}
		changed.Owner, changed.AssetID, changed.Version = key, core.NativeAssetUMIQ, changed.Version+1
	}
	if statement.ValueIn != 0 {
		if s.nonces[string(o.PublicAccount)] != o.PublicNonce || o.PublicNonce == ^uint64(0) {
			return ErrNonce
		}
		if o.Unified && changed.Amount != statement.ValueIn {
			return errors.New("unified import must consume the full genesis allocation")
		}
		if changed.Amount < statement.ValueIn {
			return ErrInsufficientBalance
		}
		var carry uint64
		pool, carry = bits.Add64(pool, statement.ValueIn, 0)
		if carry != 0 {
			return ErrBalanceOverflow
		}
		changed.Amount -= statement.ValueIn
	}
	if statement.ValueOut != 0 {
		if pool < statement.ValueOut {
			return ErrInsufficientBalance
		}
		var carry uint64
		changed.Amount, carry = bits.Add64(changed.Amount, statement.ValueOut, 0)
		if carry != 0 {
			return ErrBalanceOverflow
		}
		pool -= statement.ValueOut
	}
	if !apply {
		return nil
	}
	s.writablePrivacyTree()
	if err := s.shieldedTree.AppendPair(statement.Commitments); err != nil {
		return err
	}
	if payout != 0 {
		s.putBalance(nativeTo.Owner, nativeTo)
	}
	if o.PublicPart != 0 {
		s.putBalance(nativeFrom.Owner, nativeFrom)
		s.putNonce(nativeNonce, s.nonces[nativeNonce]+1)
	}
	if statement.ValueIn != 0 {
		s.putNonce(string(o.PublicAccount), s.nonces[string(o.PublicAccount)]+1)
	}
	if statement.ValueIn != 0 || statement.ValueOut != 0 {
		s.putBalance(key, changed)
	}
	s.shieldedPool = pool
	for _, nf := range statement.Nullifiers {
		if nf != (shielded.Field{}) {
			s.shieldedNullifiers.Add(nf)
			s.index.put(keyShieldedSpend, nf[:], nil)
		}
	}
	for i := range statement.Commitments {
		s.appendShieldedRecord(statement.Commitments[i], o.Ciphertexts[i])
	}
	return nil
}
