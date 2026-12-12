package apps

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/logix/uvm"
)

type State interface {
	Get(string) int64
	Set(string, int64)
	App(string) (Record, bool)
}
type val struct {
	typ  string
	n    int64
	addr core.AccountID
	text string
}

func num(n int64) val           { return val{typ: "int", n: n} }
func addr(a core.AccountID) val { return val{typ: "address", addr: a} }

type run struct {
	state        State
	overlay      map[string]int64
	events       []uvm.Event
	active       map[string]bool
	units, limit uint64
}
type frame struct {
	r      *run
	rec    Record
	caller core.AccountID
	env    map[string]val
}

func (r *run) charge(n uint64) error {
	if n > r.limit-r.units {
		return errors.New("execution unit limit")
	}
	r.units += n
	return nil
}
func (r *run) get(key string) int64 {
	if v, ok := r.overlay[key]; ok {
		return v
	}
	return r.state.Get(key)
}
func Execute(st State, rec Record, method string, wire []int64, caller core.AccountID, limit uint64) uvm.Receipt {
	receipt := uvm.Receipt{Contract: ID(rec.Address), Method: method, ResourceLimit: limit}
	r := &run{state: st, overlay: map[string]int64{}, active: map[string]bool{}, limit: limit}
	args, err := decodeArgs(rec.Program, method, wire)
	if err == nil {
		var v val
		v, err = r.invoke(rec, method, args, caller)
		receipt.ReturnValue = v.n
	}
	receipt.ExecutionUnits = r.units
	if err != nil {
		receipt.ErrorCode = "LOGIX_EXECUTION_FAILED"
		receipt.Error = err.Error()
		return receipt
	}
	for k, v := range r.overlay {
		st.Set(k, v)
	}
	receipt.Success = true
	receipt.Events = r.events
	return receipt
}
func decodeArgs(p *Program, method string, wire []int64) ([]val, error) {
	f, ok := p.Functions[method]
	if !ok {
		return nil, errors.New("unknown method")
	}
	var args []val
	for _, param := range f.Params {
		if len(wire) == 0 {
			return nil, errors.New("missing argument")
		}
		if param.Type == "int" {
			args = append(args, num(wire[0]))
			wire = wire[1:]
			continue
		}
		if len(wire) < 9 {
			return nil, errors.New("incomplete address argument")
		}
		a, err := FromWords(wire[:9])
		if err != nil {
			return nil, err
		}
		args = append(args, addr(a))
		wire = wire[9:]
	}
	if len(wire) != 0 {
		return nil, errors.New("extra arguments")
	}
	return args, nil
}
func (r *run) invoke(rec Record, name string, args []val, caller core.AccountID) (val, error) {
	id := ID(rec.Address)
	if r.active[id] || len(r.active) >= 8 {
		return val{}, errors.New("reentry or call depth exceeded")
	}
	if rec.Program == nil {
		return val{}, errors.New("cross-contract target requires Logix Apps v1")
	}
	fn, ok := rec.Program.Functions[name]
	if !ok || len(fn.Params) != len(args) {
		return val{}, errors.New("unknown method or invalid arity")
	}
	f := frame{r, rec, caller, map[string]val{}}
	for i, p := range fn.Params {
		if args[i].typ != p.Type {
			return val{}, errors.New("argument type mismatch")
		}
		f.env[p.Name] = args[i]
	}
	r.active[id] = true
	defer delete(r.active, id)
	v, _, err := f.block(fn.Body)
	return v, err
}
func (f *frame) block(body []Statement) (val, bool, error) {
	for _, s := range body {
		v, err := f.eval(s.Expr)
		if err != nil {
			return val{}, false, err
		}
		switch s.Op {
		case "let":
			f.env[s.Name] = v
		case "return":
			return v, true, nil
		case "if":
			branch := s.Else
			if v.n != 0 {
				branch = s.Then
			}
			result, returned, err := f.block(branch)
			if err != nil || returned {
				return result, returned, err
			}
		}
	}
	return num(0), false, nil
}
func (f *frame) eval(e Expr) (val, error) {
	if err := f.r.charge(1); err != nil {
		return val{}, err
	}
	switch e.Op {
	case "int":
		return num(e.Number), nil
	case "name":
		return val{typ: "name", text: e.Text}, nil
	case "local":
		return f.env[e.Text], nil
	case "caller":
		if err := f.caller.Validate(); err != nil {
			return val{}, errors.New("signed caller required")
		}
		return addr(f.caller), nil
	case "self":
		return addr(f.rec.Address), nil
	case "owner":
		raw, _ := hex.DecodeString(f.rec.Owner)
		a, err := core.ParseAccountID(raw)
		return addr(a), err
	}
	vs := make([]val, len(e.Args))
	for i, a := range e.Args {
		v, err := f.eval(a)
		if err != nil {
			return val{}, err
		}
		vs[i] = v
	}
	switch e.Op {
	case "require":
		if vs[0].n == 0 {
			return val{}, errors.New("require failed")
		}
		return num(1), nil
	case "emit":
		if len(f.r.events) >= 128 {
			return val{}, errors.New("event limit")
		}
		f.r.events = append(f.r.events, uvm.Event{Contract: ID(f.rec.Address), Name: vs[0].text, Value: vs[1].n})
		return num(0), nil
	case "get", "put", "getAddress", "putAddress":
		if err := f.r.charge(8); err != nil {
			return val{}, err
		}
		keys := vs[1:]
		write := strings.HasPrefix(e.Op, "put")
		if write {
			keys = keys[:len(keys)-1]
		}
		typ := "i"
		if strings.HasSuffix(e.Op, "Address") {
			typ = "a"
		}
		var pre strings.Builder
		pre.WriteString(typ + ":" + vs[0].text)
		for _, k := range keys {
			if k.typ == "int" {
				pre.WriteString(":i" + strconv.FormatInt(k.n, 10))
			} else {
				pre.WriteString(":a" + hex.EncodeToString(k.addr.Binary()))
			}
		}
		hash := sha256.Sum256([]byte(pre.String()))
		key := "@logix/" + ID(f.rec.Address) + "/" + hex.EncodeToString(hash[:])
		if typ == "i" {
			if write {
				f.r.overlay[key] = vs[len(vs)-1].n
			}
			return num(f.r.get(key)), nil
		}
		if write {
			a := vs[len(vs)-1].addr
			if err := a.Validate(); err != nil {
				return val{}, err
			}
			for i, n := range AddressWords(a) {
				f.r.overlay[key+strconv.Itoa(i)] = n
			}
			return addr(a), nil
		}
		var w [9]int64
		for i := range w {
			w[i] = f.r.get(key + strconv.Itoa(i))
		}
		a, err := FromWords(w[:])
		if err != nil {
			return addr(core.AccountID{}), nil
		}
		return addr(a), nil
	case "call":
		if vs[0].addr.Kind != core.AccountContract {
			return val{}, errors.New("target must be a contract address")
		}
		target, ok := f.r.state.App(ID(vs[0].addr))
		if !ok {
			return val{}, errors.New("target not deployed")
		}
		if err := f.r.charge(32); err != nil {
			return val{}, err
		}
		return f.r.invoke(target, vs[1].text, vs[2:], f.rec.Address)
	case "==", "!=", "<", "<=", ">", ">=":
		var yes bool
		switch e.Op {
		case "==":
			yes = vs[0] == vs[1]
		case "!=":
			yes = vs[0] != vs[1]
		case "<":
			yes = vs[0].n < vs[1].n
		case "<=":
			yes = vs[0].n <= vs[1].n
		case ">":
			yes = vs[0].n > vs[1].n
		case ">=":
			yes = vs[0].n >= vs[1].n
		}
		if yes {
			return num(1), nil
		}
		return num(0), nil
	}
	a, b := big.NewInt(vs[0].n), big.NewInt(vs[1].n)
	switch e.Op {
	case "+":
		a.Add(a, b)
	case "-":
		a.Sub(a, b)
	case "*":
		a.Mul(a, b)
	case "/", "%":
		if b.Sign() == 0 {
			return val{}, errors.New("division by zero")
		}
		if e.Op == "/" {
			a.Quo(a, b)
		} else {
			a.Rem(a, b)
		}
	case "mulDiv":
		if vs[2].n <= 0 || a.Sign() < 0 || b.Sign() < 0 {
			return val{}, errors.New("mulDiv expects nonnegative numerator and positive divisor")
		}
		a.Mul(a, b).Quo(a, big.NewInt(vs[2].n))
	default:
		return val{}, fmt.Errorf("unknown operation %s", e.Op)
	}
	if !a.IsInt64() {
		return val{}, errors.New("integer overflow")
	}
	return num(a.Int64()), nil
}
