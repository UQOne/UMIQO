package shielded

import (
	"bufio"
	"encoding/binary"

	"github.com/consensys/gnark/constraint"
)

type lgLinearPlan struct {
	draws  []lgDraw
	groups int
	terms  []lgTerm
}

type lgDraw struct{ slot, group int32 }
type lgTerm struct {
	slot, coeff int
	sources     []int32
}

func (p *lgPlan) compileLinearChecks() {
	plan := &p.linearPlan
	plan.draws = make([]lgDraw, 0, len(p.constraints)*3)
	groups := make(map[string]int32)
	terms := make(map[constraint.Term]int)
	var key []byte
	for i, g := range p.constraints {
		for j, lin := range []constraint.LinearExpression{g.L, g.R, g.O} {
			cell := p.cells[i][j]
			if len(lin) == 1 && p.wiresAt[lin[0].WireID()] == cell && p.coeff[lin[0].CoeffID()].IsOne() {
				plan.draws = append(plan.draws, lgDraw{slot: -1})
				continue
			}
			key = key[:0]
			for _, t := range lin {
				key = binary.LittleEndian.AppendUint32(key, t.CID)
				key = binary.LittleEndian.AppendUint32(key, t.VID)
			}
			group, ok := groups[string(key)]
			if !ok {
				group = int32(len(groups))
				groups[string(key)] = group
				for _, t := range lin {
					at, seen := terms[t]
					if !seen {
						at = len(plan.terms)
						terms[t] = at
						w := p.wiresAt[t.WireID()]
						plan.terms = append(plan.terms, lgTerm{slot: w.row*lgK + w.slot, coeff: t.CoeffID()})
					}
					term := &plan.terms[at]
					term.sources = append(term.sources, group)
				}
			}
			plan.draws = append(plan.draws, lgDraw{slot: int32(cell.row*lgK + cell.slot), group: group})
		}
	}
	plan.groups = len(groups)
}

func (plan *lgLinearPlan) apply(x *bufio.Reader, flat, coeff []lgF) {
	sums := make([]lgF, plan.groups)
	for _, draw := range plan.draws {
		r := lgRand(x)
		if draw.slot < 0 {
			continue
		}
		dst := &flat[draw.slot]
		dst.Sub(dst, &r)
		sum := &sums[draw.group]
		sum.Add(sum, &r)
	}
	for _, term := range plan.terms {
		sum := sums[term.sources[0]]
		for _, source := range term.sources[1:] {
			sum.Add(&sum, &sums[source])
		}
		factor := &coeff[term.coeff]
		if !factor.IsOne() {
			sum.Mul(&sum, factor)
		}
		dst := &flat[term.slot]
		dst.Add(dst, &sum)
	}
}
