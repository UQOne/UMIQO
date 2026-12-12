package shielded

import (
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"slices"
	"sync"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"
	"github.com/consensys/gnark/constraint"
	cs "github.com/consensys/gnark/constraint/bn254"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
)

const (
	lgK       = 4096
	lgD       = 2 * lgK
	lgLogN    = 15
	lgN       = 1 << lgLogN
	lgQueries = 672
	lgWidth   = lgK - lgQueries
	lgSalt    = 32
	lgHash    = 48
)

type lgF = fr.Element
type lgDigest = [lgHash]byte
type lgCell struct{ row, slot int }
type lgPlan struct {
	cells                      [][3]lgCell
	wiresAt                    []lgCell
	products                   [][3]int
	extraStart                 int
	wires, public, gates, rows int
	constraints                []constraint.R1C
	coeff                      []lgF
	digest                     lgDigest
	small, product, coset      *fft.Domain
	productOdd                 *fft.Domain
	linearPlan                 lgLinearPlan
}

var lgError = errors.New("invalid or missing transparent payment proof")

var unifiedSystem = sync.OnceValues(func() (constraint.ConstraintSystem, error) {
	return frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &unifiedCircuit{})
})

var unifiedPlan = sync.OnceValues(func() (*lgPlan, error) {
	cc, err := unifiedSystem()
	if err != nil {
		return nil, err
	}
	return newLGPlan(cc.(*cs.R1CS))
})

func newLGPlan(c *cs.R1CS) (*lgPlan, error) {
	p := &lgPlan{
		wires:  c.GetNbPublicVariables() + c.GetNbSecretVariables() + c.GetNbInternalVariables(),
		public: c.GetNbPublicVariables(), gates: c.GetNbConstraints(),
		constraints: c.GetR1Cs(), coeff: c.Coefficients,
		small: fft.NewDomain(lgK), product: fft.NewDomain(lgD),
		coset: fft.NewDomain(lgN, fft.WithShift(fft.GeneratorFullMultiplicativeGroup())),
	}
	p.productOdd = fft.NewDomain(lgK, fft.WithShift(p.product.Generator))
	if len(p.constraints) != p.gates {
		return nil, lgError
	}
	for _, g := range p.constraints {
		for _, lin := range []constraint.LinearExpression{g.L, g.R, g.O} {
			for _, t := range lin {
				if t.IsConstant() || t.WireID() < 0 || t.WireID() >= p.wires || t.CoeffID() < 0 || t.CoeffID() >= len(p.coeff) {
					return nil, lgError
				}
			}
		}
	}
	p.pack()
	var square lgF
	square.Square(&p.product.Generator)
	if square != p.small.Generator || p.public != 16 || p.maxBytes() > 3<<20 {
		return nil, lgError
	}
	h := sha512.New384()
	h.Write([]byte("UMIQO/Ligero/packed payment relation\x00"))
	put := func(n int) { var b [8]byte; binary.BigEndian.PutUint64(b[:], uint64(n)); h.Write(b[:]) }
	for _, v := range []int{lgK, lgD, lgN, lgQueries, p.wires, p.public, p.gates, p.rows} {
		put(v)
	}
	for _, group := range p.products {
		for _, row := range group {
			put(row)
		}
	}
	coefficientBytes := make([][fr.Bytes]byte, len(p.coeff))
	for i := range p.coeff {
		coefficientBytes[i] = p.coeff[i].Bytes()
	}
	for i, g := range p.constraints {
		for _, cell := range p.cells[i] {
			put(cell.row)
			put(cell.slot)
		}
		for _, lin := range []constraint.LinearExpression{g.L, g.R, g.O} {
			put(len(lin))
			for _, t := range lin {
				put(t.WireID())
				h.Write(coefficientBytes[t.CoeffID()][:])
			}
		}
	}
	copy(p.digest[:], h.Sum(nil))
	p.compileLinearChecks()
	return p, nil
}

func (p *lgPlan) pack() {
	p.cells = make([][3]lgCell, p.gates)
	var singles []int
	packed, base := 0, 0
	for i := 0; i < p.gates; {
		if i+2 < p.gates {
			a, b, c := p.constraints[i], p.constraints[i+1], p.constraints[i+2]
			forward := slices.Equal(c.L, b.O) && slices.Equal(c.R, a.L)
			reverse := slices.Equal(c.R, b.O) && slices.Equal(c.L, a.L)
			if (forward || reverse) && slices.Equal(a.L, a.R) && slices.Equal(b.L, a.O) && slices.Equal(b.R, a.O) {
				if packed%lgWidth == 0 {
					base = p.rows
					p.rows += 4
					p.products = append(p.products, [3]int{base, base, base + 1}, [3]int{base + 1, base + 1, base + 2}, [3]int{base + 2, base, base + 3})
				}
				col := lgQueries + packed%lgWidth
				x, t, u, v := lgCell{base, col}, lgCell{base + 1, col}, lgCell{base + 2, col}, lgCell{base + 3, col}
				p.cells[i] = [3]lgCell{x, x, t}
				p.cells[i+1] = [3]lgCell{t, t, u}
				p.cells[i+2] = [3]lgCell{u, x, v}
				if !forward {
					p.cells[i+2] = [3]lgCell{x, u, v}
				}
				packed++
				i += 3
				continue
			}
		}
		singles = append(singles, i)
		i++
	}
	for k, i := range singles {
		if k%lgWidth == 0 {
			base = p.rows
			p.rows += 3
			p.products = append(p.products, [3]int{base, base + 1, base + 2})
		}
		for j := 0; j < 3; j++ {
			p.cells[i][j] = lgCell{base + j, lgQueries + k%lgWidth}
		}
	}
	p.wiresAt = make([]lgCell, p.wires)
	for i, g := range p.constraints {
		for j, lin := range []constraint.LinearExpression{g.L, g.R, g.O} {
			if len(lin) == 1 && p.coeff[lin[0].CoeffID()].IsOne() {
				p.wiresAt[lin[0].WireID()] = p.cells[i][j]
			}
		}
	}
	p.extraStart = p.rows
	n := 0
	for i, cell := range p.wiresAt {
		if cell.slot == 0 {
			p.wiresAt[i] = lgCell{p.extraStart + n/lgWidth, lgQueries + n%lgWidth}
			n++
		}
	}
	p.rows += 3 + (n+lgWidth-1)/lgWidth
}

const lgResponseBytes = (lgK + 2*lgD - lgWidth) * fr.Bytes

func (p *lgPlan) baseBytes() int {
	return lgHash + lgResponseBytes + lgQueries*(lgSalt+p.rows*fr.Bytes)
}

func (p *lgPlan) maxBytes() int { return p.baseBytes() + lgQueries*lgLogN*lgHash }
func (p *lgPlan) validSize(n int) bool {
	return n >= p.baseBytes() && n <= p.maxBytes() && (n-p.baseBytes())%lgHash == 0
}
