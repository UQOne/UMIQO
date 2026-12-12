package consensus

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"sync"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

type ValidatorRecord struct {
	ID           []byte `json:"id"`
	Stake        uint64 `json:"stake"`
	ServiceScore uint32 `json:"service_score"`
	MissedVotes  uint64 `json:"missed_votes"`
	Active       bool   `json:"active"`
}

type Registry struct {
	mu      sync.RWMutex
	records map[string]ValidatorRecord
}

func NewRegistry(records []ValidatorRecord) (*Registry, error) {
	r := &Registry{records: map[string]ValidatorRecord{}}
	for _, v := range records {
		if err := r.Register(v); err != nil {
			return nil, err
		}
	}
	return r, nil
}
func (r *Registry) Register(v ValidatorRecord) error {
	if !signing.ValidAuthority(v.ID) {
		return errors.New("invalid validator signing identity")
	}
	if v.Stake == 0 {
		return errors.New("validator stake must be positive")
	}
	if v.ServiceScore == 0 {
		v.ServiceScore = 10_000
	}
	if v.ServiceScore > 10_000 {
		return errors.New("service score exceeds 10000")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	key := string(v.ID)
	if _, ok := r.records[key]; ok {
		return errors.New("validator already registered")
	}
	v.ID = append([]byte(nil), v.ID...)
	v.Active = true
	r.records[key] = v
	return nil
}
func (r *Registry) Record(id []byte) (ValidatorRecord, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	v, ok := r.records[string(id)]
	return v, ok
}
func (r *Registry) Miss(id []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.records[string(id)]
	if !ok {
		return
	}
	v.MissedVotes++
	if v.ServiceScore > 100 {
		v.ServiceScore -= 100
	} else {
		v.ServiceScore = 1
	}
	r.records[string(id)] = v
}
func (r *Registry) Reward(id []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.records[string(id)]
	if !ok {
		return
	}
	if v.ServiceScore < 10_000 {
		v.ServiceScore += 10
		if v.ServiceScore > 10_000 {
			v.ServiceScore = 10_000
		}
	}
	r.records[string(id)] = v
}
func (r *Registry) Active() []ValidatorRecord {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := []ValidatorRecord{}
	for _, v := range r.records {
		if v.Active {
			v.ID = append([]byte(nil), v.ID...)
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return string(out[i].ID) < string(out[j].ID) })
	return out
}

type Epoch struct {
	Number      uint64            `json:"number"`
	StartHeight uint64            `json:"start_height"`
	EndHeight   uint64            `json:"end_height"`
	Committee   []ValidatorRecord `json:"committee"`
}

func BuildEpoch(number, epochLength uint64, committeeSize int, seed core.Hash, registry *Registry) (Epoch, error) {
	if epochLength == 0 {
		return Epoch{}, errors.New("epoch length must be positive")
	}
	active := registry.Active()
	if len(active) == 0 {
		return Epoch{}, errors.New("no active validators")
	}
	if committeeSize <= 0 || committeeSize > len(active) {
		committeeSize = len(active)
	}
	sort.Slice(active, func(i, j int) bool {
		a := committeeRank(seed, number, active[i].ID)
		b := committeeRank(seed, number, active[j].ID)
		return string(a[:]) < string(b[:])
	})
	return Epoch{Number: number, StartHeight: number*epochLength + 1, EndHeight: (number + 1) * epochLength, Committee: active[:committeeSize]}, nil
}
func committeeRank(seed core.Hash, epoch uint64, id []byte) core.Hash {
	h := signing.DigestFor(id)
	_, _ = h.Write(seed[:])
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], epoch)
	_, _ = h.Write(b[:])
	_, _ = h.Write(id)
	var out core.Hash
	copy(out[:], h.Sum(nil))
	return out
}
func (e Epoch) Proposer(height uint64, previous core.Hash) (ValidatorRecord, error) {
	if height < e.StartHeight || height > e.EndHeight {
		return ValidatorRecord{}, errors.New("height outside epoch")
	}
	weighted := make([]Validator, 0, len(e.Committee))
	for _, v := range e.Committee {
		effective := v.Stake * uint64(v.ServiceScore) / 10_000
		if effective == 0 {
			effective = 1
		}
		weighted = append(weighted, Validator{ID: v.ID, Stake: effective})
	}
	selector, err := New(weighted)
	if err != nil {
		return ValidatorRecord{}, err
	}
	chosen := selector.Proposer(height, previous)
	for _, v := range e.Committee {
		if string(v.ID) == string(chosen.ID) {
			return v, nil
		}
	}
	return ValidatorRecord{}, errors.New("proposer not in committee")
}

type Vote struct {
	Height    uint64    `json:"height"`
	Round     uint32    `json:"round"`
	BlockHash core.Hash `json:"block_hash"`
	Voter     []byte    `json:"voter"`
	Signature []byte    `json:"signature"`
}

func (v Vote) bytes() []byte {
	raw := make([]byte, 8+4+32)
	binary.BigEndian.PutUint64(raw[:8], v.Height)
	binary.BigEndian.PutUint32(raw[8:12], v.Round)
	copy(raw[12:], v.BlockHash[:])
	return raw
}
func (v *Vote) Sign(key signing.PrivateKey) error {
	v.Voter = append([]byte(nil), signing.Public(key)...)
	var err error
	v.Signature, err = signing.Sign(key, v.bytes())
	return err
}
func (v Vote) Verify() error {
	if !signing.ValidAuthority(v.Voter) || !signing.Verify(v.Voter, v.bytes(), v.Signature) {
		return errors.New("invalid vote signature")
	}
	return nil
}

type DoubleSignEvidence struct {
	First  Vote `json:"first"`
	Second Vote `json:"second"`
}

func (e DoubleSignEvidence) Verify() error {
	if err := e.First.Verify(); err != nil {
		return err
	}
	if err := e.Second.Verify(); err != nil {
		return err
	}
	if string(e.First.Voter) != string(e.Second.Voter) || e.First.Height != e.Second.Height || e.First.Round != e.Second.Round || e.First.BlockHash == e.Second.BlockHash {
		return errors.New("votes do not prove double signing")
	}
	return nil
}

type FinalityCertificate struct {
	Height      uint64    `json:"height"`
	Round       uint32    `json:"round"`
	BlockHash   core.Hash `json:"block_hash"`
	Votes       []Vote    `json:"votes"`
	SignedStake uint64    `json:"signed_stake"`
	TotalStake  uint64    `json:"total_stake"`
}

func committeeStakes(committee []ValidatorRecord) (map[string]uint64, uint64, error) {
	stakes := make(map[string]uint64, len(committee))
	var total uint64
	for _, v := range committee {
		if !signing.ValidAuthority(v.ID) {
			return nil, 0, errors.New("invalid committee validator ID")
		}
		id := string(v.ID)
		if _, exists := stakes[id]; exists {
			return nil, 0, errors.New("duplicate committee validator ID")
		}
		if !v.Active {
			stakes[id] = 0
			continue
		}
		if v.Stake == 0 || v.Stake > ^uint64(0)-total {
			return nil, 0, errors.New("invalid committee stake")
		}
		stakes[id] = v.Stake
		total += v.Stake
	}
	if total == 0 {
		return nil, 0, errors.New("committee has no active stake")
	}
	for id, stake := range stakes {
		if stake == 0 {
			delete(stakes, id)
		}
	}
	return stakes, total, nil
}

func snapshotCommittee(committee []ValidatorRecord) ([]ValidatorRecord, error) {
	snapshot := append([]ValidatorRecord(nil), committee...)
	for i := range snapshot {
		snapshot[i].ID = append([]byte(nil), snapshot[i].ID...)
	}
	if _, _, err := committeeStakes(snapshot); err != nil {
		return nil, err
	}
	return snapshot, nil
}

func (c FinalityCertificate) Verify(committee []ValidatorRecord) error {
	stakes, total, err := committeeStakes(committee)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	var signed uint64
	for _, v := range c.Votes {
		if v.Height != c.Height || v.Round != c.Round || v.BlockHash != c.BlockHash {
			return errors.New("vote does not match certificate")
		}
		if err := v.Verify(); err != nil {
			return err
		}
		key := string(v.Voter)
		stake, ok := stakes[key]
		if !ok || seen[key] {
			return errors.New("unknown or duplicate voter")
		}
		seen[key] = true
		signed += stake
	}
	if signed < quorum(total) {
		return fmt.Errorf("insufficient quorum: %d/%d", signed, total)
	}
	if c.SignedStake != signed || c.TotalStake != total {
		return errors.New("certificate stake metadata mismatch")
	}
	return nil
}
func quorum(total uint64) uint64          { return total - total/3 }
func QuorumThreshold(total uint64) uint64 { return quorum(total) }

type VoteCollector struct {
	committeeErr error
	committee    []ValidatorRecord
	votes        map[string]Vote
}

func NewVoteCollector(committee []ValidatorRecord) *VoteCollector {
	snapshot, err := snapshotCommittee(committee)
	return &VoteCollector{committee: snapshot, committeeErr: err, votes: map[string]Vote{}}
}
func voteKey(v Vote) string { return fmt.Sprintf("%d/%d/%x", v.Height, v.Round, v.Voter) }
func (c *VoteCollector) Add(v Vote) (*FinalityCertificate, *DoubleSignEvidence, error) {
	if c.committeeErr != nil {
		return nil, nil, c.committeeErr
	}
	if err := v.Verify(); err != nil {
		return nil, nil, err
	}
	member := false
	for _, candidate := range c.committee {
		if candidate.Active && string(candidate.ID) == string(v.Voter) {
			member = true
			break
		}
	}
	if !member {
		return nil, nil, errors.New("voter is not in committee")
	}
	key := voteKey(v)
	if previous, ok := c.votes[key]; ok {
		if previous.BlockHash != v.BlockHash {
			evidence := &DoubleSignEvidence{First: previous, Second: v}
			return nil, evidence, nil
		}
		return nil, nil, nil
	}
	c.votes[key] = v
	cert := FinalityCertificate{Height: v.Height, Round: v.Round, BlockHash: v.BlockHash}
	for _, candidate := range c.votes {
		if candidate.Height == v.Height && candidate.Round == v.Round && candidate.BlockHash == v.BlockHash {
			cert.Votes = append(cert.Votes, candidate)
		}
	}
	sort.Slice(cert.Votes, func(i, j int) bool { return string(cert.Votes[i].Voter) < string(cert.Votes[j].Voter) })
	for _, member := range c.committee {
		if member.Active {
			cert.TotalStake += member.Stake
		}
	}
	for _, vote := range cert.Votes {
		for _, member := range c.committee {
			if string(vote.Voter) == string(member.ID) {
				cert.SignedStake += member.Stake
				break
			}
		}
	}
	if cert.SignedStake < quorum(cert.TotalStake) {
		return nil, nil, nil
	}
	return &cert, nil, cert.Verify(c.committee)
}
