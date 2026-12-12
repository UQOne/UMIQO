package rollout

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/genesis"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/p2p"
)

type Plan struct {
	Chain       string `json:"chain_context"`
	Previous    string `json:"previous_sha256"`
	Candidate   string `json:"candidate_sha256"`
	Protocol    string `json:"protocol"`
	Earliest    uint64 `json:"earliest_height"`
	Deadline    uint64 `json:"finish_before_height"`
	ProofHeight uint64 `json:"finality_api_height,omitempty"`
	Expires     int64  `json:"expires_unix"`
}
type Release struct {
	Plan      Plan
	Approvals []core.GovernanceSignature
}

func (p Plan) Digest() []byte {
	b, _ := json.Marshal(p)
	h := sha256.Sum256(append([]byte("UMIQO_ROLLING_RELEASE\x00"), b...))
	return h[:]
}
func FileHash(name string) (string, error) {
	f, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if s, err := f.Stat(); err != nil || !s.Mode().IsRegular() {
		return "", fmt.Errorf("expected a regular release file")
	}
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func Chain(d genesis.Document) string {
	h, _ := core.ParseHash(d.GenesisHash)
	return core.ChainContextID(d.NetworkID, h).String()
}
func (p Plan) Validate(d genesis.Document, now time.Time) error {
	if d.Consensus == nil || p.Chain != Chain(d) || p.Protocol != p2p.ProtocolVersion || p.Candidate == p.Previous || p.Earliest == 0 || p.Deadline <= p.Earliest || p.Expires <= now.Unix() {
		return fmt.Errorf("wrong chain, incompatible protocol, invalid or expired release window")
	}
	for _, s := range []string{p.Previous, p.Candidate} {
		if h, e := core.ParseHash(s); e != nil || h.String() != s || h == (core.Hash{}) {
			return fmt.Errorf("invalid artifact digest")
		}
	}
	if p.ProofHeight != 0 && (p.ProofHeight <= p.Deadline || p.ProofHeight-p.Deadline < d.Consensus.Governance.MinDelayBlocks) {
		return fmt.Errorf("activation requires advance notice after rollout")
	}
	return nil
}
func (r Release) Verify(d genesis.Document, now time.Time) error {
	if err := r.Plan.Validate(d, now); err != nil {
		return err
	}
	policy := d.Consensus.Governance
	if d.Consensus.HybridSignatures {
		if err := policy.ValidateHybrid(); err != nil {
			return err
		}
	}
	if err := policy.Validate(); err != nil {
		return err
	}
	if len(r.Approvals) < int(policy.Threshold) || len(r.Approvals) > len(policy.Keys) {
		return fmt.Errorf("insufficient or excessive approvals")
	}
	seen := map[string]bool{}
	for _, a := range r.Approvals {
		member := false
		for _, pub := range policy.Keys {
			if bytes.Equal(pub, a.PublicKey) {
				member = true
				break
			}
		}
		if !member || seen[string(a.PublicKey)] || !signing.Verify(a.PublicKey, r.Plan.Digest(), a.Signature) {
			return fmt.Errorf("invalid, duplicate or untrusted release approval")
		}
		seen[string(a.PublicKey)] = true
	}
	return nil
}

func (r Release) CheckFiles(previous, candidate string) error {
	if previous == candidate {
		return fmt.Errorf("two distinct local binaries required")
	}
	for file, want := range map[string]string{previous: r.Plan.Previous, candidate: r.Plan.Candidate} {
		if h, e := FileHash(file); e != nil || h != want {
			return fmt.Errorf("unverified local artifact %s", file)
		}
	}
	return nil
}
