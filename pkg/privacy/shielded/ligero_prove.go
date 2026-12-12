package shielded

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"io"
	"runtime"
	"slices"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"
	cs "github.com/consensys/gnark/constraint/bn254"
)

func (p *lgPlan) prove(sol *cs.R1CSSolution, primary []byte) ([]byte, error) {
	commitment, err := p.prepareCommitment(sol, extendRows)
	if err != nil {
		return nil, err
	}
	return p.finishProof(commitment, p.statement(sol.W[1:p.public], primary))
}

type lgExtendRows func(*lgPlan, [][]lgF, *fft.Domain, func(int, []lgF))

type lgCommitment struct {
	pub            fr.Vector
	table, encoded [][]lgF
	salts          [][lgSalt]byte
	tree           []lgDigest
}

func (p *lgPlan) prepareCommitment(sol *cs.R1CSSolution, extend lgExtendRows) (*lgCommitment, error) {
	if len(sol.W) != p.wires || len(sol.A) != p.gates || len(sol.B) != p.gates || len(sol.C) != p.gates || !sol.W[0].IsOne() {
		return nil, lgError
	}
	pub := sol.W[1:p.public]
	var seed [64]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	x := lgStream("private randomness", seed[:])
	clear(seed[:])
	table := p.rowsFor(sol, x)
	for i, cell := range p.wiresAt {
		if table[3+cell.row][cell.slot] != sol.W[i] {
			return nil, lgError
		}
	}
	for j, v := range []fr.Vector{sol.A, sol.B, sol.C} {
		for i, value := range v {
			cell := p.cells[i][j]
			if table[3+cell.row][cell.slot] != value {
				return nil, lgError
			}
		}
	}
	return p.commit(pub, table, x, extend), nil
}

func (p *lgPlan) proveTable(pub fr.Vector, statement lgDigest, table [][]lgF, x *bufio.Reader) ([]byte, error) {
	return p.finishProof(p.commit(pub, table, x, extendRows), statement)
}

func (p *lgPlan) commit(pub fr.Vector, table [][]lgF, x *bufio.Reader, extend lgExtendRows) *lgCommitment {
	encoded := make([][]lgF, p.rows)
	extend(p, table, p.coset, func(i int, full []lgF) { encoded[i] = full })
	salts := make([][lgSalt]byte, lgN)
	for i := range salts {
		io.ReadFull(x, salts[i][:])
	}
	tree := buildLGTree(salts, encoded)
	return &lgCommitment{pub: slices.Clone(pub), table: table, encoded: encoded, salts: salts, tree: tree}
}

func lgSubtree(offset int, salts [][lgSalt]byte, encoded [][]lgF) []lgDigest {
	n := len(salts)
	tree := make([]lgDigest, 2*n)
	leaf := make([]byte, 3+lgSalt+len(encoded)*fr.Bytes)
	for i := range salts {
		tree[n+i] = lgLeafBuffered(leaf, offset+i, salts[i][:], encoded, i)
	}
	for i := n - 1; i > 0; i-- {
		tree[i] = lgNode(tree[2*i], tree[2*i+1])
	}
	return tree
}

var buildLGTree = func(salts [][lgSalt]byte, rows [][]lgF) []lgDigest {
	const lanes = 4
	n := len(salts)
	if n < lanes || runtime.GOMAXPROCS(0) == 1 {
		return lgSubtree(0, salts, rows)
	}
	tree := make([]lgDigest, 2*n)
	lgParallel(lanes, func(lane int) {
		first, last := lane*n/lanes, (lane+1)*n/lanes
		leaf := make([]byte, 3+lgSalt+len(rows)*fr.Bytes)
		for col := first; col < last; col++ {
			tree[n+col] = lgLeafBuffered(leaf, col, salts[col][:], rows, col)
		}
		for lo, hi := (n+first)/2, (n+last)/2; lo >= lanes; lo, hi = lo/2, hi/2 {
			for i := lo; i < hi; i++ {
				tree[i] = lgNode(tree[2*i], tree[2*i+1])
			}
		}
	})
	for i := lanes - 1; i > 0; i-- {
		tree[i] = lgNode(tree[2*i], tree[2*i+1])
	}
	return tree
}

func (p *lgPlan) finishProof(commitment *lgCommitment, statement lgDigest) ([]byte, error) {
	root := commitment.tree[1]
	checks := p.checks(commitment.pub, statement, root)
	response := p.respond(commitment.table, checks)
	var b bytes.Buffer
	slots := lgIndices(statement, root, response)
	_, siblings := lgFrontier(slots)
	size := p.baseBytes() + len(siblings)*lgHash
	b.Grow(size)
	b.Write(root[:])
	b.Write(response)
	for _, col := range slots {
		b.Write(commitment.salts[col][:])
		for _, r := range commitment.encoded {
			v := r[col].Bytes()
			b.Write(v[:])
		}
	}
	for _, i := range siblings {
		b.Write(commitment.tree[i][:])
	}
	if b.Len() != size {
		return nil, lgError
	}
	return b.Bytes(), nil
}
