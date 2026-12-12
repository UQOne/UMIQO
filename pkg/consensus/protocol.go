package consensus

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

type MessageType string

const (
	MessageProposal  MessageType = "PROPOSAL"
	MessageVote      MessageType = "VOTE"
	MessagePrevote   MessageType = "PREVOTE"
	MessagePrecommit MessageType = "PRECOMMIT"
)

type Message struct {
	ConsensusVersion uint8       `json:"consensus_version"`
	ChainContext     core.Hash   `json:"chain_context"`
	NetworkID        string      `json:"network_id"`
	Epoch            uint64      `json:"epoch"`
	Height           uint64      `json:"height"`
	Round            uint32      `json:"round"`
	ValidatorSetHash core.Hash   `json:"validator_set_hash"`
	BlockHash        core.Hash   `json:"block_hash"`
	ValidQCID        core.Hash   `json:"valid_qc_id,omitempty"`
	ValidatorID      []byte      `json:"validator_id"`
	Type             MessageType `json:"message_type"`
	Signature        []byte      `json:"signature"`
}

func (m Message) signingHash() core.Hash {
	h := signing.DigestFor(m.ValidatorID)
	writeField := func(raw []byte) {
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(raw)))
		_, _ = h.Write(size[:])
		_, _ = h.Write(raw)
	}
	domain := "UMIQO_QC_ID_V2"
	switch m.Type {
	case MessageProposal:
		domain = "UMIQO_BLOCK_PROPOSAL_V2"
	case MessagePrevote:
		domain = "UMIQO_PREVOTE_V2"
	case MessagePrecommit:
		domain = "UMIQO_PRECOMMIT_V2"
	}
	writeField([]byte(domain))
	writeField([]byte("consensus/v2"))
	writeField([]byte("CONSENSUS_MESSAGE"))
	_, _ = h.Write(m.ChainContext[:])
	writeField([]byte(m.NetworkID))
	var number [8]byte
	binary.BigEndian.PutUint64(number[:], m.Epoch)
	_, _ = h.Write(number[:])
	binary.BigEndian.PutUint64(number[:], m.Height)
	_, _ = h.Write(number[:])
	var round [4]byte
	binary.BigEndian.PutUint32(round[:], m.Round)
	_, _ = h.Write(round[:])
	_, _ = h.Write(m.BlockHash[:])
	_, _ = h.Write(m.ValidatorSetHash[:])
	_, _ = h.Write(m.ValidQCID[:])
	writeField(m.ValidatorID)
	writeField([]byte(m.Type))
	var out core.Hash
	copy(out[:], h.Sum(nil))
	return out
}
func (m *Message) Sign(key signing.PrivateKey) error {
	m.ConsensusVersion = 2
	m.ValidatorID = append([]byte(nil), signing.Public(key)...)
	hash := m.signingHash()
	var err error
	m.Signature, err = signing.Sign(key, hash[:])
	return err
}
func (m Message) Verify() error {
	if m.ConsensusVersion != 2 || m.ChainContext == (core.Hash{}) || m.ValidatorSetHash == (core.Hash{}) || m.NetworkID == "" || m.Height == 0 {
		return errors.New("consensus domain is incomplete")
	}
	if m.Type != MessageProposal && m.Type != MessageVote && m.Type != MessagePrevote && m.Type != MessagePrecommit {
		return errors.New("unknown consensus message type")
	}
	if !signing.ValidShape(m.ValidatorID, m.Signature) {
		return errors.New("invalid consensus signer")
	}
	hash := m.signingHash()
	if !signing.VerifyConsensusDigest(m.ValidatorID, hash, m.Signature) {
		return errors.New("invalid consensus signature")
	}
	return nil
}
func (m Message) ID() core.Hash {
	h := signing.DigestFor(m.ValidatorID)
	messageDigest := m.signingHash()
	_, _ = h.Write(messageDigest[:])
	_, _ = h.Write(m.Signature)
	var out core.Hash
	copy(out[:], h.Sum(nil))
	return out
}

type Proposal struct {
	BatchReference []byte       `json:"batch_reference,omitempty"`
	Message        Message      `json:"message"`
	Block          core.Block   `json:"block"`
	ValidQC        *Certificate `json:"valid_qc,omitempty"`
}

func (p Proposal) Verify() error {
	if len(p.BatchReference) != 0 {
		return errors.New("compact proposal requires expansion")
	}
	if p.Message.Type != MessageProposal {
		return errors.New("not a proposal message")
	}
	if err := p.Message.Verify(); err != nil {
		return err
	}
	if err := p.Block.Verify(); err != nil {
		return err
	}
	if p.Message.Height != p.Block.Header.Height || p.Message.BlockHash != p.Block.Hash() {
		return errors.New("proposal envelope does not match block")
	}
	if p.ValidQC == nil && p.Message.ValidQCID != (core.Hash{}) {
		return errors.New("proposal references missing valid QC")
	}
	if p.ValidQC != nil && (p.ValidQC.Phase != MessagePrevote || p.ValidQC.Height != p.Message.Height || p.ValidQC.BlockHash != p.Message.BlockHash || p.ValidQC.Round >= p.Message.Round) {
		return errors.New("proposal valid QC does not justify the proposed value")
	}
	if p.ValidQC != nil && (p.ValidQC.ChainContext != p.Message.ChainContext || p.ValidQC.ValidatorSetHash != p.Message.ValidatorSetHash || p.ValidQC.ID() != p.Message.ValidQCID) {
		return errors.New("proposal valid QC identity mismatch")
	}
	return nil
}

type Certificate struct {
	ConsensusVersion uint8       `json:"consensus_version"`
	ChainContext     core.Hash   `json:"chain_context"`
	NetworkID        string      `json:"network_id"`
	Epoch            uint64      `json:"epoch"`
	Height           uint64      `json:"height"`
	Round            uint32      `json:"round"`
	BlockHash        core.Hash   `json:"block_hash"`
	ValidatorSetHash core.Hash   `json:"validator_set_hash"`
	SignerBitmap     []byte      `json:"signer_bitmap"`
	Votes            []Message   `json:"votes"`
	SignedStake      uint64      `json:"signed_stake"`
	TotalStake       uint64      `json:"total_stake"`
	Phase            MessageType `json:"phase"`
}
type FinalizedBlock struct {
	Block       core.Block  `json:"block"`
	Certificate Certificate `json:"certificate"`
}

func (c Certificate) Verify(committee []ValidatorRecord) error {
	if c.ConsensusVersion != 2 || c.ChainContext == (core.Hash{}) {
		return errors.New("certificate is not consensus/v2")
	}
	stakes, total, err := committeeStakes(committee)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	var signed uint64
	var previousSigner []byte
	phase := c.Phase
	if phase == "" {
		phase = MessageVote
	}
	for _, vote := range c.Votes {
		if vote.Type != phase || vote.ChainContext != c.ChainContext || vote.ValidatorSetHash != c.ValidatorSetHash || vote.NetworkID != c.NetworkID || vote.Epoch != c.Epoch || vote.Height != c.Height || vote.Round != c.Round || vote.BlockHash != c.BlockHash {
			return errors.New("vote does not match certificate domain")
		}
		key := string(vote.ValidatorID)
		if previousSigner != nil && string(previousSigner) >= key {
			return errors.New("certificate signatures are not in canonical signer order")
		}
		stake, ok := stakes[key]
		if !ok || seen[key] {
			return errors.New("unknown or duplicate certificate voter")
		}
		if err := vote.Verify(); err != nil {
			return err
		}
		seen[key] = true
		previousSigner = vote.ValidatorID
		signed += stake
	}
	if signed < quorum(total) {
		return fmt.Errorf("insufficient certificate quorum: %d/%d", signed, total)
	}
	if c.SignedStake != signed || c.TotalStake != total {
		return errors.New("certificate stake metadata mismatch")
	}
	if c.ValidatorSetHash != ValidatorSetHash(committee) {
		return errors.New("certificate validator set hash mismatch")
	}
	expectedBitmap := SignerBitmap(committee, c.Votes)
	if len(c.SignerBitmap) != len(expectedBitmap) {
		return errors.New("certificate signer bitmap length mismatch")
	}
	for index := range expectedBitmap {
		if c.SignerBitmap[index] != expectedBitmap[index] {
			return errors.New("certificate signer bitmap mismatch")
		}
	}
	return nil
}

func (c Certificate) ID() core.Hash {
	canonical := c
	canonical.SignedStake, canonical.TotalStake = 0, 0
	raw, _ := json.Marshal(canonical)
	var suite []byte
	for _, v := range c.Votes {
		if signing.UsesSHA3(v.ValidatorID) {
			suite = v.ValidatorID
			break
		}
	}
	h := signing.DigestFor(suite)
	h.Write([]byte("UMIQO_CERTIFICATE_ID_V2"))
	h.Write(c.ChainContext[:])
	h.Write(raw)
	var out core.Hash
	copy(out[:], h.Sum(nil))
	return out
}

type EquivocationEvidence struct {
	First  Message `json:"first"`
	Second Message `json:"second"`
}

func (e EquivocationEvidence) Verify() error {
	if err := e.First.Verify(); err != nil {
		return err
	}
	if err := e.Second.Verify(); err != nil {
		return err
	}
	if e.First.Type != e.Second.Type || e.First.ChainContext != e.Second.ChainContext || e.First.ValidatorSetHash != e.Second.ValidatorSetHash || e.First.NetworkID != e.Second.NetworkID || e.First.Epoch != e.Second.Epoch || e.First.Height != e.Second.Height || e.First.Round != e.Second.Round || string(e.First.ValidatorID) != string(e.Second.ValidatorID) || e.First.BlockHash == e.Second.BlockHash {
		return errors.New("messages do not prove equivocation")
	}
	return nil
}

type ProtocolCollector struct {
	committeeErr     error
	committee        []ValidatorRecord
	votes            map[string]Message
	phase            MessageType
	networkID        string
	epoch            uint64
	height           uint64
	round            uint32
	chainContext     core.Hash
	validatorSetHash core.Hash
	domainSet        bool
	duplicates       uint64
	competingVotes   uint64
	rejected         map[VoteRejectReason]uint64
	firstVoteAt      time.Time
	lastVoteAt       time.Time
	quorumReachedAt  time.Time
	certificateAt    time.Time
}

type VoteRejectReason string

const (
	RejectBadSignature          VoteRejectReason = "BAD_SIGNATURE"
	RejectUnknownValidator      VoteRejectReason = "UNKNOWN_VALIDATOR"
	RejectWrongNetwork          VoteRejectReason = "WRONG_NETWORK"
	RejectWrongEpoch            VoteRejectReason = "WRONG_EPOCH"
	RejectWrongHeight           VoteRejectReason = "WRONG_HEIGHT"
	RejectWrongRound            VoteRejectReason = "WRONG_ROUND"
	RejectWrongPhase            VoteRejectReason = "WRONG_PHASE"
	RejectStaleRound            VoteRejectReason = "STALE_ROUND"
	RejectDuplicate             VoteRejectReason = "DUPLICATE"
	RejectConflictingVote       VoteRejectReason = "CONFLICTING_VOTE"
	RejectInvalidBlockHash      VoteRejectReason = "INVALID_BLOCK_HASH"
	RejectLowerDurableVoteRound VoteRejectReason = "LOWER_THAN_DURABLE_VOTE_ROUND"
)

type CollectorSnapshot struct {
	NetworkID            string                      `json:"network_id"`
	Epoch                uint64                      `json:"epoch"`
	Height               uint64                      `json:"height"`
	Round                uint32                      `json:"round"`
	Phase                MessageType                 `json:"phase"`
	BlockHash            string                      `json:"block_hash"`
	ExpectedVotingWeight uint64                      `json:"expected_voting_weight"`
	RequiredVotingWeight uint64                      `json:"required_voting_weight"`
	AcceptedVotingWeight uint64                      `json:"accepted_voting_weight"`
	MissingVotingWeight  uint64                      `json:"missing_voting_weight"`
	UniqueVoters         int                         `json:"unique_voters"`
	DuplicateVotes       uint64                      `json:"duplicate_votes"`
	CompetingVotes       uint64                      `json:"competing_votes"`
	MissingValidators    []string                    `json:"missing_validators"`
	Rejected             map[VoteRejectReason]uint64 `json:"rejected"`
	FirstVoteReceivedAt  *time.Time                  `json:"first_vote_received_at,omitempty"`
	LastVoteReceivedAt   *time.Time                  `json:"last_vote_received_at,omitempty"`
	QuorumReachedAt      *time.Time                  `json:"quorum_reached_at,omitempty"`
	CertificateBuiltAt   *time.Time                  `json:"certificate_built_at,omitempty"`
}

func (c *ProtocolCollector) Count(networkID string, epoch, height uint64, round uint32, hash core.Hash) int {
	count := 0
	for _, vote := range c.votes {
		if vote.NetworkID == networkID && vote.Epoch == epoch && vote.Height == height && vote.Round == round && vote.BlockHash == hash {
			count++
		}
	}
	return count
}

func NewProtocolCollector(committee []ValidatorRecord) *ProtocolCollector {
	return NewPhaseCollector(committee, MessageVote)
}
func NewPhaseCollector(committee []ValidatorRecord, phase MessageType) *ProtocolCollector {
	snapshot, err := snapshotCommittee(committee)
	return &ProtocolCollector{committee: snapshot, committeeErr: err, votes: map[string]Message{}, phase: phase, rejected: map[VoteRejectReason]uint64{}}
}
func NewDomainCollector(committee []ValidatorRecord, networkID string, epoch, height uint64, round uint32, phase MessageType) *ProtocolCollector {
	collector := NewPhaseCollector(committee, phase)
	collector.networkID, collector.epoch, collector.height, collector.round, collector.domainSet = networkID, epoch, height, round, true
	return collector
}
func protocolKey(m Message) string {
	return fmt.Sprintf("%x/%x/%s/%d/%d/%d/%x", m.ChainContext, m.ValidatorSetHash, m.NetworkID, m.Epoch, m.Height, m.Round, m.ValidatorID)
}
func (c *ProtocolCollector) Add(vote Message) (*Certificate, *EquivocationEvidence, error) {
	if c.committeeErr != nil {
		return nil, nil, c.committeeErr
	}
	if c.chainContext == (core.Hash{}) {
		c.chainContext, c.validatorSetHash = vote.ChainContext, vote.ValidatorSetHash
	}
	if vote.ChainContext != c.chainContext || vote.ValidatorSetHash != c.validatorSetHash {
		c.reject(RejectWrongNetwork)
		return nil, nil, errors.New("collector vote has wrong chain context or validator set")
	}
	if vote.Type != c.phase {
		c.reject(RejectWrongPhase)
		return nil, nil, fmt.Errorf("collector accepts %s only", c.phase)
	}
	if c.domainSet {
		if vote.NetworkID != c.networkID {
			c.reject(RejectWrongNetwork)
			return nil, nil, errors.New("collector vote has wrong network")
		}
		if vote.Epoch != c.epoch {
			c.reject(RejectWrongEpoch)
			return nil, nil, errors.New("collector vote has wrong epoch")
		}
		if vote.Height != c.height {
			c.reject(RejectWrongHeight)
			return nil, nil, errors.New("collector vote has wrong height")
		}
		if vote.Round != c.round {
			if vote.Round < c.round {
				c.reject(RejectStaleRound)
			} else {
				c.reject(RejectWrongRound)
			}
			return nil, nil, errors.New("collector vote has wrong round")
		}
	}
	if vote.BlockHash == (core.Hash{}) {
		c.reject(RejectInvalidBlockHash)
		return nil, nil, errors.New("collector vote has empty block hash")
	}
	member := false
	for _, v := range c.committee {
		if v.Active && string(v.ID) == string(vote.ValidatorID) {
			member = true
			break
		}
	}
	if !member {
		c.reject(RejectUnknownValidator)
		return nil, nil, errors.New("vote signer is not in committee")
	}
	if err := vote.Verify(); err != nil {
		c.reject(RejectBadSignature)
		return nil, nil, err
	}
	key := protocolKey(vote)
	if previous, ok := c.votes[key]; ok {
		if previous.BlockHash != vote.BlockHash {
			c.competingVotes++
			c.reject(RejectConflictingVote)
			return nil, &EquivocationEvidence{First: previous, Second: vote}, nil
		}
		c.duplicates++
		c.reject(RejectDuplicate)
		return nil, nil, nil
	}
	now := time.Now().UTC()
	if c.firstVoteAt.IsZero() {
		c.firstVoteAt = now
	}
	c.lastVoteAt = now
	c.votes[key] = vote
	cert := Certificate{ConsensusVersion: 2, ChainContext: vote.ChainContext, NetworkID: vote.NetworkID, Epoch: vote.Epoch, Height: vote.Height, Round: vote.Round, BlockHash: vote.BlockHash, Phase: c.phase, ValidatorSetHash: ValidatorSetHash(c.committee)}
	for _, candidate := range c.votes {
		if candidate.ChainContext == vote.ChainContext && candidate.ValidatorSetHash == vote.ValidatorSetHash && candidate.NetworkID == vote.NetworkID && candidate.Epoch == vote.Epoch && candidate.Height == vote.Height && candidate.Round == vote.Round && candidate.BlockHash == vote.BlockHash {
			cert.Votes = append(cert.Votes, candidate)
		}
	}
	sort.Slice(cert.Votes, func(i, j int) bool { return string(cert.Votes[i].ValidatorID) < string(cert.Votes[j].ValidatorID) })
	for _, v := range c.committee {
		if v.Active {
			cert.TotalStake += v.Stake
		}
	}
	for _, signedVote := range cert.Votes {
		for _, v := range c.committee {
			if string(v.ID) == string(signedVote.ValidatorID) {
				cert.SignedStake += v.Stake
				break
			}
		}
	}
	cert.SignerBitmap = SignerBitmap(c.committee, cert.Votes)
	if cert.SignedStake < quorum(cert.TotalStake) {
		return nil, nil, nil
	}
	if c.quorumReachedAt.IsZero() {
		c.quorumReachedAt = time.Now().UTC()
	}
	c.certificateAt = time.Now().UTC()
	return &cert, nil, cert.Verify(c.committee)
}

func (c *ProtocolCollector) reject(reason VoteRejectReason) {
	if c.rejected == nil {
		c.rejected = map[VoteRejectReason]uint64{}
	}
	c.rejected[reason]++
}

func (c *ProtocolCollector) Snapshot(networkID string, epoch, height uint64, round uint32, hash core.Hash) CollectorSnapshot {
	snapshot := CollectorSnapshot{NetworkID: networkID, Epoch: epoch, Height: height, Round: round, Phase: c.phase, BlockHash: hash.String(), Rejected: map[VoteRejectReason]uint64{}}
	signedForHash := map[string]bool{}
	unique := map[string]bool{}
	for _, validator := range c.committee {
		if validator.Active {
			snapshot.ExpectedVotingWeight += validator.Stake
		}
	}
	snapshot.RequiredVotingWeight = quorum(snapshot.ExpectedVotingWeight)
	for _, vote := range c.votes {
		if vote.NetworkID != networkID || vote.Epoch != epoch || vote.Height != height || vote.Round != round {
			continue
		}
		unique[string(vote.ValidatorID)] = true
		if vote.BlockHash == hash {
			signedForHash[string(vote.ValidatorID)] = true
		} else {
			snapshot.CompetingVotes++
		}
	}
	for _, validator := range c.committee {
		if !validator.Active {
			continue
		}
		if signedForHash[string(validator.ID)] {
			snapshot.AcceptedVotingWeight += validator.Stake
		} else {
			snapshot.MissingVotingWeight += validator.Stake
			snapshot.MissingValidators = append(snapshot.MissingValidators, hex.EncodeToString(validator.ID))
		}
	}
	snapshot.UniqueVoters = len(unique)
	snapshot.DuplicateVotes = c.duplicates
	snapshot.CompetingVotes += c.competingVotes
	for reason, count := range c.rejected {
		snapshot.Rejected[reason] = count
	}
	copyTime := func(value time.Time) *time.Time {
		if value.IsZero() {
			return nil
		}
		copy := value
		return &copy
	}
	snapshot.FirstVoteReceivedAt = copyTime(c.firstVoteAt)
	snapshot.LastVoteReceivedAt = copyTime(c.lastVoteAt)
	snapshot.QuorumReachedAt = copyTime(c.quorumReachedAt)
	snapshot.CertificateBuiltAt = copyTime(c.certificateAt)
	return snapshot
}

func (c *ProtocolCollector) Snapshots() []CollectorSnapshot {
	networkID, epoch, height, round := c.networkID, c.epoch, c.height, c.round
	if !c.domainSet {
		for _, vote := range c.votes {
			networkID, epoch, height, round = vote.NetworkID, vote.Epoch, vote.Height, vote.Round
			break
		}
	}
	hashes := map[core.Hash]bool{}
	for _, vote := range c.votes {
		if vote.NetworkID == networkID && vote.Epoch == epoch && vote.Height == height && vote.Round == round {
			hashes[vote.BlockHash] = true
		}
	}
	if len(hashes) == 0 {
		hashes[core.Hash{}] = true
	}
	out := make([]CollectorSnapshot, 0, len(hashes))
	for hash := range hashes {
		out = append(out, c.Snapshot(networkID, epoch, height, round, hash))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].BlockHash < out[j].BlockHash })
	return out
}
