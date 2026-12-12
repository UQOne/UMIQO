package consensus

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"

	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/storage/journal"
)

const (
	voteJournalUpsert  = uint16(1)
	voteJournalPrune   = uint16(2)
	voteCheckpointSpan = uint64(64)
)

type VoteGuard struct {
	mu      sync.Mutex
	path    string
	votes   map[string]Message
	wal     *journal.Journal
	pending map[string]bool
	cond    *sync.Cond
}

func OpenVoteGuard(path string) (*VoteGuard, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	g := &VoteGuard{path: abs, votes: map[string]Message{}, pending: map[string]bool{}}
	sequence, snapshot, found, err := journal.ReadSnapshot(abs)
	if err != nil {
		return nil, err
	}
	if found {
		if err = json.Unmarshal(snapshot, &g.votes); err != nil {
			return nil, err
		}
	} else {
		raw, readErr := os.ReadFile(abs)
		if readErr == nil {
			if err = json.Unmarshal(raw, &g.votes); err != nil {
				return nil, err
			}
		} else if !errors.Is(readErr, os.ErrNotExist) {
			return nil, readErr
		}
	}
	var records []journal.Record
	g.wal, records, err = journal.Open(abs+".wal", sequence)
	if err != nil {
		return nil, err
	}
	for _, record := range records {
		switch record.Type {
		case voteJournalUpsert:
			var message Message
			if err = json.Unmarshal(record.Payload, &message); err != nil {
				return nil, err
			}
			g.votes[guardKey(message)] = message
		case voteJournalPrune:
			var height uint64
			if err = json.Unmarshal(record.Payload, &height); err != nil {
				return nil, err
			}
			for key, message := range g.votes {
				if message.Height <= height {
					delete(g.votes, key)
				}
			}
		default:
			return nil, fmt.Errorf("unknown vote journal record type %d", record.Type)
		}
	}
	for _, message := range g.votes {
		if message.ConsensusVersion != 2 || message.ChainContext == ([32]byte{}) || message.ValidatorSetHash == ([32]byte{}) {
			return nil, errors.New("incompatible consensus WAL; consensus-wal/v2 required")
		}
	}
	g.cond = sync.NewCond(&g.mu)
	return g, nil
}

func guardKey(m Message) string {
	if m.Type == MessageVote {
		return fmt.Sprintf("%x/%x/%s/%d/%d/VOTE", m.ChainContext, m.ValidatorSetHash, m.NetworkID, m.Epoch, m.Height)
	}
	return fmt.Sprintf("%x/%x/%s/%d/%d/%d/%s", m.ChainContext, m.ValidatorSetHash, m.NetworkID, m.Epoch, m.Height, m.Round, m.Type)
}
func (g *VoteGuard) Sign(message Message, key signing.PrivateKey) (Message, *EquivocationEvidence, error) {
	if err := message.Sign(key); err != nil {
		return Message{}, nil, err
	}
	slot := guardKey(message)
	g.mu.Lock()
	for g.pending[slot] {
		g.cond.Wait()
	}
	if previous, ok := g.votes[slot]; ok {
		if previous.BlockHash == message.BlockHash {
			if message.Type == MessagePrecommit && message.Round > previous.Round {
			} else {
				g.mu.Unlock()
				return previous, nil, nil
			}
		} else {
			evidence := &EquivocationEvidence{First: previous, Second: message}
			g.mu.Unlock()
			return Message{}, evidence, errors.New("refusing to equivocate")
		}
	}
	g.pending[slot] = true
	g.mu.Unlock()
	payload, err := json.Marshal(message)
	if err != nil {
		g.finishPending(slot)
		return Message{}, nil, err
	}
	_, err = g.wal.AppendCommit(voteJournalUpsert, payload, func(uint64) {
		g.mu.Lock()
		g.votes[slot] = message
		delete(g.pending, slot)
		g.cond.Broadcast()
		g.mu.Unlock()
	})
	if err != nil {
		g.finishPending(slot)
		return Message{}, nil, err
	}
	return message, nil, nil
}
func (g *VoteGuard) finishPending(slot string) {
	g.mu.Lock()
	delete(g.pending, slot)
	g.cond.Broadcast()
	g.mu.Unlock()
}
func (g *VoteGuard) Messages() []Message {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]Message, 0, len(g.votes))
	for _, message := range g.votes {
		out = append(out, message)
	}
	return out
}
func (g *VoteGuard) RecoveryMessages(networkID string, height uint64, limit int) []Message {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]Message, 0)
	var locked Message
	hasLock := false
	for _, message := range g.votes {
		if message.NetworkID == networkID && message.Height == height && (message.Type == MessagePrevote || message.Type == MessagePrecommit) {
			out = append(out, message)
			if message.Type == MessagePrecommit && (!hasLock || message.Round > locked.Round) {
				locked, hasLock = message, true
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Round == out[j].Round {
			return out[i].Type < out[j].Type
		}
		return out[i].Round > out[j].Round
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	appendUnique := func(message Message) {
		for _, existing := range out {
			if existing.ID() == message.ID() {
				return
			}
		}
		out = append(out, message)
	}
	if hasLock {
		appendUnique(locked)
		for _, prevote := range g.votes {
			if prevote.ChainContext == locked.ChainContext && prevote.ValidatorSetHash == locked.ValidatorSetHash && prevote.NetworkID == locked.NetworkID && prevote.Epoch == locked.Epoch && prevote.Height == locked.Height && prevote.Round == locked.Round && prevote.Type == MessagePrevote {
				appendUnique(prevote)
				break
			}
		}
	}
	return out
}
func (g *VoteGuard) RemoveFinalized(height uint64) error {
	g.mu.Lock()
	hasVotes := false
	for _, vote := range g.votes {
		if vote.Height <= height {
			hasVotes = true
			break
		}
	}
	g.mu.Unlock()
	if !hasVotes {
		return nil
	}
	payload, err := json.Marshal(height)
	if err != nil {
		return err
	}
	if _, err = g.wal.AppendCommit(voteJournalPrune, payload, func(uint64) {
		g.mu.Lock()
		for key, message := range g.votes {
			if message.Height <= height {
				delete(g.votes, key)
			}
		}
		g.mu.Unlock()
	}); err != nil {
		return err
	}
	if height%voteCheckpointSpan != 0 {
		return nil
	}
	return g.wal.CompactWith(g.path, func(uint64) ([]byte, error) {
		g.mu.Lock()
		defer g.mu.Unlock()
		return json.Marshal(g.votes)
	})
}

func (g *VoteGuard) JournalMetrics() journal.Metrics { return g.wal.Metrics() }
func (g *VoteGuard) Locked(networkID string, epoch, height uint64) (Message, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var locked Message
	found := false
	for _, message := range g.votes {
		if message.NetworkID == networkID && message.Epoch == epoch && message.Height == height && message.Type == MessagePrecommit && (!found || message.Round > locked.Round) {
			locked = message
			found = true
		}
	}
	return locked, found
}

func (g *VoteGuard) HighestVoteRound(networkID string, epoch, height uint64) (uint32, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var highest uint32
	found := false
	for _, message := range g.votes {
		if message.NetworkID != networkID || message.Epoch != epoch || message.Height != height || (message.Type != MessagePrevote && message.Type != MessagePrecommit) {
			continue
		}
		if !found || message.Round > highest {
			highest = message.Round
			found = true
		}
	}
	return highest, found
}
func (g *VoteGuard) Message(networkID string, epoch, height uint64, round uint32, messageType MessageType) (Message, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, message := range g.votes {
		if message.NetworkID == networkID && message.Epoch == epoch && message.Height == height && message.Round == round && message.Type == messageType {
			return message, true
		}
	}
	return Message{}, false
}
