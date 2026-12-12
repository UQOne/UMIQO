package shielded

import (
	"bufio"
	"bytes"
	"runtime"
	"slices"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	cs "github.com/consensys/gnark/constraint/bn254"
)

type lgChecks struct {
	ldt, quad []lgF
	linear    [][]lgF
	target    lgF
}

func (p *lgPlan) checks(pub fr.Vector, statement, root lgDigest) *lgChecks {
	x := lgStream("constraints", statement[:], root[:])
	c := &lgChecks{ldt: make([]lgF, p.rows-3), quad: make([]lgF, len(p.products)), linear: make([][]lgF, p.rows-3)}
	flat := make([]lgF, len(c.linear)*lgK)
	for i := range c.ldt {
		c.ldt[i] = lgRand(x)
		c.linear[i] = flat[i*lgK : (i+1)*lgK : (i+1)*lgK]
	}
	for i := range c.quad {
		c.quad[i] = lgRand(x)
	}
	wire := func(i int) *lgF { cell := p.wiresAt[i]; return &c.linear[cell.row][cell.slot] }
	for i := 0; i < p.public; i++ {
		r := lgRand(x)
		*wire(i) = r
		if i > 0 {
			r.Mul(&r, &pub[i-1])
		}
		c.target.Add(&c.target, &r)
	}
	p.linearPlan.apply(x, flat, p.coeff)
	return c
}

func (p *lgPlan) rowsFor(sol *cs.R1CSSolution, x *bufio.Reader) [][]lgF {
	table := make([][]lgF, p.rows)
	for i := range table {
		n, r := lgK, lgQueries
		if i == 0 {
			r = lgK
		}
		if i == 1 || i == 2 {
			n, r = lgD, lgD
		}
		table[i] = make([]lgF, n)
		for j := 0; j < r; j++ {
			table[i][j] = lgRand(x)
		}
	}
	var sum lgF
	for j := lgQueries; j < lgK; j++ {
		sum.Add(&sum, &table[1][2*j])
		table[2][2*j].SetZero()
	}
	a := &table[1][2*lgQueries]
	a.Sub(a, &sum)
	for i, w := range sol.W {
		cell := p.wiresAt[i]
		if cell.row >= p.extraStart {
			table[3+cell.row][cell.slot] = w
		}
	}
	for j, v := range []fr.Vector{sol.A, sol.B, sol.C} {
		for i, f := range v {
			cell := p.cells[i][j]
			table[3+cell.row][cell.slot] = f
		}
	}
	return table
}

func lgAcc(dst *lgF, a, b *lgF) {
	var f lgF
	f.Mul(a, b)
	dst.Add(dst, &f)
}

func lgMulCheck(dst, a, b, c, r *lgF) {
	var z lgF
	z.Mul(a, b).Sub(&z, c)
	lgAcc(dst, &z, r)
}

func (p *lgPlan) respond(table [][]lgF, c *lgChecks) []byte {
	l, d, q := table[0], table[1], table[2]
	witnessRows := table[3:]
	inputs := append(slices.Clone(witnessRows), c.linear...)
	extensions := make([][]lgF, len(inputs))
	extendRows(p, inputs, p.product, func(i int, full []lgF) { extensions[i] = full })
	expanded, linear := extensions[:len(witnessRows)], extensions[len(witnessRows):]
	lanes := min(4, runtime.GOMAXPROCS(0))
	lgParallel(lanes, func(lane int) {
		lo, hi := lane*lgK/lanes, (lane+1)*lgK/lanes
		for i, r := range witnessRows {
			for j := lo; j < hi; j++ {
				lgAcc(&l[j], &r[j], &c.ldt[i])
			}
			v, lin := expanded[i], linear[i]
			for j := 2 * lo; j < 2*hi; j++ {
				lgAcc(&d[j], &v[j], &lin[j])
			}
		}
		for i, t := range p.products {
			for j := 2 * lo; j < 2*hi; j++ {
				lgMulCheck(&q[j], &expanded[t[0]][j], &expanded[t[1]][j], &expanded[t[2]][j], &c.quad[i])
			}
		}
	})
	var b bytes.Buffer
	b.Grow(lgResponseBytes)
	lgWrite(&b, l)
	lgWrite(&b, d)
	lgWrite(&b, q[:2*lgQueries])
	for j := lgQueries; j < lgK; j++ {
		lgWrite(&b, q[2*j+1:2*j+2])
	}
	return b.Bytes()
}
