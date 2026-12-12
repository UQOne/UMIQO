package shielded

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"runtime"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/groth16"
	backendwitness "github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/constraint"
	cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

const MaxProofBytes = 1024
const MaxVerifierKeyBytes = 64 << 10
const CircuitVersion = "umiqo-privacy-devnet-kernel/1"

type Prover struct {
	unified bool
	system  constraint.ConstraintSystem
	key     groth16.ProvingKey
}

var walletCoinProof func(bool)
var walletPrepareCommitment func(*lgPlan, func() ([]byte, error)) ([]byte, *lgCommitment, error)

type Verifier struct {
	direct  bool
	unified bool
	key     groth16.VerifyingKey
	context [32]byte
	bridge  *BridgeVerifier
}

func (p *Prover) WriteProvingKey(w io.Writer) error {
	if p == nil || p.key == nil {
		return errors.New("privacy prover not configured")
	}
	_, err := p.key.WriteTo(w)
	return err
}

func (p *Prover) WriteUncompressedProvingKey(w io.Writer) error {
	if p == nil || p.key == nil {
		return errors.New("privacy prover not configured")
	}
	_, err := p.key.WriteRawTo(w)
	return err
}

type Verified struct {
	statement Statement
	valid     bool
}

func (v Verified) Statement() (Statement, bool) { return v.statement, v.valid }

func SetupDevnet() (*Prover, []byte, error) {
	return setupCoin(false)
}
func SetupUnifiedDevnet() (*Prover, []byte, error) { return setupCoin(true) }
func setupCoin(unified bool) (*Prover, []byte, error) {
	var c frontend.Circuit = &circuit{}
	if unified {
		c = &unifiedCircuit{}
	}
	system, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, c)
	if err != nil {
		return nil, nil, err
	}
	pk, vk, err := groth16.Setup(system)
	if err != nil {
		return nil, nil, err
	}
	var raw bytes.Buffer
	if _, err = vk.WriteTo(&raw); err != nil {
		return nil, nil, err
	}
	return &Prover{system: system, key: pk, unified: unified}, raw.Bytes(), nil
}

func LoadVerifier(raw []byte, pinnedHash, context [32]byte) (*Verifier, error) {
	return LoadPaymentVerifier(raw, pinnedHash, context, CircuitVersion)
}
func LoadPaymentVerifier(raw []byte, pinnedHash, context [32]byte, version string) (*Verifier, error) {
	if version != CircuitVersion && !IsUnifiedCircuit(version) {
		return nil, errors.New("unknown payment circuit")
	}
	if len(raw) == 0 || len(raw) > MaxVerifierKeyBytes || context == ([32]byte{}) || pinnedHash == ([32]byte{}) || sha256.Sum256(raw) != pinnedHash {
		return nil, errors.New("invalid or unpinned privacy verifier key")
	}
	vk := groth16.NewVerifyingKey(ecc.BN254)
	r := bytes.NewReader(raw)
	if _, err := vk.ReadFrom(r); err != nil {
		return nil, err
	}
	if r.Len() != 0 {
		return nil, errors.New("trailing verifier key bytes")
	}
	unified := IsUnifiedCircuit(version)
	expected := 12
	if unified {
		expected += 3
	}
	if vk.NbPublicWitness() != expected {
		return nil, errors.New("payment verifier has wrong public input count")
	}
	return &Verifier{key: vk, context: context, unified: unified, direct: version == DirectCircuitVersion}, nil
}

func (p *Prover) Prove(s Statement, witness Witness) ([]byte, error) {
	return p.ProveOperation(Operation{Statement: s}, witness)
}
func (p *Prover) Unified() bool { return p != nil && p.unified }
func (p *Prover) ProveOperation(o Operation, witness Witness) ([]byte, error) {
	s := o.Statement
	if p == nil || p.key == nil || p.unified != o.Unified {
		return nil, errors.New("privacy prover not configured for this operation")
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	var c frontend.Circuit = assignment(s, witness)
	if p.unified {
		if err := o.validateUnified(); err != nil {
			return nil, err
		}
		c = unifiedAssignment(o, witness)
	}
	w, err := frontend.NewWitness(c, ecc.BN254.ScalarField())
	if err != nil {
		return nil, err
	}
	if walletCoinProof != nil {
		walletCoinProof(true)
		defer walletCoinProof(false)
	}
	if !p.unified {
		return p.primaryProof(w)
	}
	plan, err := unifiedPlan()
	if err != nil {
		return nil, err
	}
	var primary []byte
	var prepared *lgCommitment
	if walletPrepareCommitment != nil {
		primary, prepared, err = walletPrepareCommitment(plan, func() ([]byte, error) { return p.primaryProof(w) })
	} else if runtime.GOARCH != "wasm" && runtime.GOMAXPROCS(0) > 1 && p.independentSolvers() {
		primary, prepared, err = p.prepareUnified(plan, w)
	} else {
		primary, err = p.primaryProof(w)
	}
	if err != nil {
		return nil, err
	}
	var transparent []byte
	if prepared != nil {
		transparent, err = plan.finishProof(prepared, plan.statement(prepared.pub, primary))
	} else {
		solution, solveErr := p.system.Solve(w)
		if solveErr != nil {
			return nil, solveErr
		}
		transparent, err = plan.prove(solution.(*cs.R1CSSolution), primary)
	}
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(core.UnifiedProofMagic)+2+len(primary)+len(transparent))
	out = append(out, core.UnifiedProofMagic...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(primary)))
	out = append(out, primary...)
	return append(out, transparent...), nil
}

func (p *Prover) independentSolvers() bool {
	system, ok := p.system.(*cs.R1CS)
	if !ok {
		return false
	}
	for _, blueprint := range system.Blueprints {
		if _, stateful := blueprint.(constraint.BlueprintStateful[constraint.U64]); stateful {
			return false
		}
	}
	return true
}

func (p *Prover) prepareUnified(plan *lgPlan, w backendwitness.Witness) ([]byte, *lgCommitment, error) {
	done := make(chan struct{})
	var prepared *lgCommitment
	var prepareErr error
	go func() {
		defer close(done)
		sol, err := p.system.Solve(w)
		if err != nil {
			prepareErr = err
			return
		}
		prepared, prepareErr = plan.prepareCommitment(sol.(*cs.R1CSSolution), extendRows)
	}()
	primary, err := p.primaryProof(w)
	<-done
	if err != nil {
		return nil, nil, err
	}
	return primary, prepared, prepareErr
}

func (p *Prover) primaryProof(w backendwitness.Witness) ([]byte, error) {
	proof, err := groth16.Prove(p.system, p.key, w)
	if err != nil {
		return nil, err
	}
	var raw bytes.Buffer
	if _, err = proof.WriteTo(&raw); err != nil {
		return nil, err
	}
	if raw.Len() > MaxProofBytes {
		return nil, errors.New("privacy proof exceeds limit")
	}
	return raw.Bytes(), nil
}

func (v *Verifier) Verify(s Statement, raw []byte) (Verified, error) {
	return v.verifyPayment(Operation{Statement: s}, raw)
}
func (v *Verifier) verifyPayment(o Operation, raw []byte) (Verified, error) {
	s := o.Statement
	if v == nil || v.key == nil || v.unified != o.Unified {
		return Verified{}, errors.New("privacy verifier not configured")
	}
	if s.Context != v.context {
		return Verified{}, errors.New("privacy chain context mismatch")
	}
	if err := s.Validate(); err != nil {
		return Verified{}, err
	}
	var transparent []byte
	var plan *lgPlan
	if v.unified {
		off := len(core.UnifiedProofMagic)
		if len(raw) < off+2 || len(raw) > core.MaxShieldedProofBytes || !bytes.HasPrefix(raw, []byte(core.UnifiedProofMagic)) {
			return Verified{}, lgError
		}
		n := int(binary.BigEndian.Uint16(raw[off:]))
		raw = raw[off+2:]
		if n < 1 || n > MaxProofBytes || n >= len(raw) {
			return Verified{}, lgError
		}
		var err error
		plan, err = unifiedPlan()
		if err != nil {
			return Verified{}, err
		}
		transparent, raw = raw[n:], raw[:n]
		if !plan.validSize(len(transparent)) {
			return Verified{}, lgError
		}
	}
	if len(raw) == 0 || len(raw) > MaxProofBytes {
		return Verified{}, errors.New("invalid privacy proof size")
	}
	proof := groth16.NewProof(ecc.BN254)
	r := bytes.NewReader(raw)
	if _, err := proof.ReadFrom(r); err != nil {
		return Verified{}, err
	}
	if r.Len() != 0 {
		return Verified{}, errors.New("trailing privacy proof bytes")
	}
	var c frontend.Circuit = assignment(s, Witness{})
	if v.unified {
		c = unifiedAssignment(o, Witness{})
	}
	public, err := frontend.NewWitness(c, ecc.BN254.ScalarField(), frontend.PublicOnly())
	if err != nil {
		return Verified{}, err
	}
	if err = groth16.Verify(proof, v.key, public); err != nil {
		return Verified{}, err
	}
	if v.unified {
		var canonical bytes.Buffer
		if _, err = proof.WriteTo(&canonical); err != nil || !bytes.Equal(raw, canonical.Bytes()) {
			return Verified{}, lgError
		}
		if err = plan.verify(public.Vector().(fr.Vector), raw, transparent); err != nil {
			return Verified{}, err
		}
	}
	return Verified{statement: s, valid: true}, nil
}
