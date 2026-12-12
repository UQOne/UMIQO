package shielded

import (
	"bytes"
	"io"
	"runtime"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
)

func (p *lgPlan) verify(pub fr.Vector, primary, raw []byte) error {
	if len(pub)+1 != p.public || !p.validSize(len(raw)) {
		return lgError
	}
	statement := p.statement(pub, primary)
	r := bytes.NewReader(raw)
	var root lgDigest
	if _, err := io.ReadFull(r, root[:]); err != nil {
		return lgError
	}
	response := raw[lgHash : lgHash+lgResponseBytes]
	slots := lgIndices(statement, root, response)
	parents, siblings := lgFrontier(slots)
	if len(raw) != p.baseBytes()+len(siblings)*lgHash {
		return lgError
	}
	l, d, q := make([]lgF, lgK), make([]lgF, lgD), make([]lgF, lgD)
	if lgRead(r, l) != nil || lgRead(r, d) != nil || lgRead(r, q[:2*lgQueries]) != nil {
		return lgError
	}
	var sum lgF
	for j := lgQueries; j < lgK; j++ {
		if lgRead(r, q[2*j+1:2*j+2]) != nil {
			return lgError
		}
		sum.Add(&sum, &d[2*j])
	}
	opened := make([][]lgF, p.rows)
	for i := range opened {
		opened[i] = make([]lgF, lgQueries)
	}
	var at [2 * lgN]uint16
	tree := make([]lgDigest, 1, len(slots)+len(siblings)+len(parents)+1)
	leaf := make([]byte, 3+lgSalt+p.rows*fr.Bytes)
	var salt [lgSalt]byte
	for j, col := range slots {
		if _, err := io.ReadFull(r, salt[:]); err != nil {
			return lgError
		}
		for _, v := range opened {
			if lgRead(r, v[j:j+1]) != nil {
				return lgError
			}
		}
		at[lgN+col] = uint16(len(tree))
		tree = append(tree, lgLeafBuffered(leaf, col, salt[:], opened, j))
	}
	for _, i := range siblings {
		at[i] = uint16(len(tree))
		tree = append(tree, lgDigest{})
		if _, err := io.ReadFull(r, tree[at[i]][:]); err != nil {
			return lgError
		}
	}
	for _, i := range parents {
		a, b := at[2*i], at[2*i+1]
		if a == 0 || b == 0 {
			return lgError
		}
		at[i] = uint16(len(tree))
		tree = append(tree, lgNode(tree[a], tree[b]))
	}
	if at[1] == 0 || tree[at[1]] != root || r.Len() != 0 {
		return lgError
	}
	c := p.checks(pub, statement, root)
	if sum != c.target {
		return lgError
	}
	low, lin, quad := opened[0], opened[1], opened[2]
	rows := append([][]lgF{l, d, q}, c.linear...)
	p.openRows(rows, slots)
	for i, row := range opened[3:] {
		coeff := c.linear[i]
		for j := range slots {
			lgAcc(&low[j], &row[j], &c.ldt[i])
			lgAcc(&lin[j], &row[j], &coeff[j])
		}
	}
	for i, t := range p.products {
		for j := range slots {
			lgMulCheck(&quad[j], &opened[3+t[0]][j], &opened[3+t[1]][j], &opened[3+t[2]][j], &c.quad[i])
		}
	}
	for j := range slots {
		if low[j] != l[j] || lin[j] != d[j] || quad[j] != q[j] {
			return lgError
		}
	}
	return nil
}

func (p *lgPlan) openRows(rows [][]lgF, slots []int) {
	visit := func(i int, full []lgF) {
		for j, col := range slots {
			rows[i][j] = full[col]
		}
	}
	if runtime.GOARCH == "wasm" {
		extendRows(p, rows, p.coset, visit)
		return
	}
	plan := lgOpenings(slots)
	workers := min(len(rows), runtime.GOMAXPROCS(0), 4)
	lgParallel(workers, func(worker int) {
		scratch := make([]lgF, lgN)
		for i := worker; i < len(rows); i += workers {
			visit(i, p.extendInto(rows[i], p.coset, scratch, plan))
		}
	})
}
