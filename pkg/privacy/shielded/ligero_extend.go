package shielded

import (
	"math/bits"
	"runtime"
	"sync"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr/fft"
)

func lgParallel(n int, f func(int)) {
	workers := min(n, runtime.GOMAXPROCS(0), 4)
	if workers < 2 {
		for i := 0; i < n; i++ {
			f(i)
		}
		return
	}
	var wg sync.WaitGroup
	for start := 0; start < workers; start++ {
		wg.Go(func() {
			for i := start; i < n; i += workers {
				f(i)
			}
		})
	}
	wg.Wait()
}

func (p *lgPlan) extend(row []lgF, to *fft.Domain) []lgF {
	return p.extendInto(row, to, nil, nil)
}

type lgOpeningPlan [lgLogN][]int

func lgOpenings(slots []int) *lgOpeningPlan {
	var plan lgOpeningPlan
	for half := 1024; half < lgN; half *= 2 {
		stage := bits.TrailingZeros(uint(lgN / (2 * half)))
		selected := make([]bool, half)
		for _, col := range slots {
			selected[col&(half-1)] = true
		}
		plan[stage] = make([]int, 0, len(slots))
		for j, used := range selected {
			if used {
				plan[stage] = append(plan[stage], j)
			}
		}
	}
	return &plan
}

func (p *lgPlan) extendInto(row []lgF, to *fft.Domain, out []lgF, plan *lgOpeningPlan) []lgF {
	if to == p.product && len(row) == lgK {
		out := make([]lgF, lgD)
		odd := out[lgK:]
		copy(odd, row)
		p.small.FFTInverse(odd, fft.DIF, fft.WithNbTasks(1))
		p.productOdd.FFT(odd, fft.DIT, fft.OnCoset(), fft.WithNbTasks(1))
		for i := range row {
			out[2*i], out[2*i+1] = row[i], odd[i]
		}
		return out
	}
	from := p.small
	if len(row) == lgD {
		from = p.product
	}
	if out == nil {
		out = make([]lgF, int(to.Cardinality))
	} else {
		clear(out[len(row):])
	}
	copy(out, row)
	from.FFTInverse(out[:len(row)], fft.DIF, fft.WithNbTasks(1))
	fft.BitReverse(out[:len(row)])
	if to == p.coset {
		powers, err := to.CosetTable()
		if err != nil {
			to.FFT(out, fft.DIF, fft.OnCoset(), fft.WithNbTasks(1))
			fft.BitReverse(out)
			return out
		}
		coeff := fr.Vector(out[:len(row)])
		coeff.Mul(coeff, powers[:len(row)])
		if twiddles, err := to.Twiddles(); err == nil {
			fft.BitReverse(coeff)
			stride := len(out) / len(row)
			for i := len(coeff) - 1; i >= 0; i-- {
				v := coeff[i]
				for j := range stride {
					out[i*stride+j] = v
				}
			}
			for half := stride; half < len(out); half *= 2 {
				stage := bits.TrailingZeros(uint(len(out) / (2 * half)))
				for start := 0; start < len(out); start += 2 * half {
					l, r := out[start:start+half], out[start+half:start+2*half]
					if plan != nil && plan[stage] != nil {
						for _, j := range plan[stage] {
							if j != 0 {
								r[j].Mul(&r[j], &twiddles[stage][j])
							}
							fr.Butterfly(&l[j], &r[j])
						}
						continue
					}
					upper := fr.Vector(r[1:])
					upper.Mul(upper, twiddles[stage][1:half])
					for j := range l {
						fr.Butterfly(&l[j], &r[j])
					}
				}
			}
			return out
		}
	}
	to.FFT(out, fft.DIF, fft.WithNbTasks(1))
	fft.BitReverse(out)
	return out
}

var extendRows = func(p *lgPlan, rows [][]lgF, domain *fft.Domain, visit func(int, []lgF)) {
	lgParallel(len(rows), func(i int) { visit(i, p.extend(rows[i], domain)) })
}
