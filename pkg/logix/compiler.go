package logix

import (
	"fmt"

	"github.com/UQOne/UMIQO/pkg/logix/uvm"
)

func Check(c Contract) error {
	if c.Name == "" {
		return fmt.Errorf("contract name is required")
	}
	seenFns := map[string]bool{}
	events := map[string]bool{}
	for _, event := range c.Events {
		if events[event] {
			return fmt.Errorf("duplicate event %q", event)
		}
		events[event] = true
	}
	for _, fn := range c.Functions {
		if fn.Permission != "" && fn.Permission != "public" && fn.Permission != "validator" {
			return fmt.Errorf("unknown permission %q", fn.Permission)
		}
		if seenFns[fn.Name] {
			return fmt.Errorf("duplicate function %q", fn.Name)
		}
		seenFns[fn.Name] = true
		params := map[string]bool{}
		for _, p := range fn.Parameters {
			if params[p.Name] {
				return fmt.Errorf("duplicate parameter %q", p.Name)
			}
			params[p.Name] = true
		}
		for _, s := range fn.Body {
			if s.Kind == "emit" && !events[s.Key] {
				return fmt.Errorf("unknown event %q", s.Key)
			}
			if s.Value.Identifier != "" && !params[s.Value.Identifier] {
				return fmt.Errorf("unknown identifier %q", s.Value.Identifier)
			}
		}
	}
	return nil
}

func Compile(src string) (uvm.Program, error) {
	c, err := Parse(src)
	if err != nil {
		return uvm.Program{}, err
	}
	ir, err := Lower(c)
	if err != nil {
		return uvm.Program{}, err
	}
	if _, err = StaticExecutionUnits(ir); err != nil {
		return uvm.Program{}, err
	}
	p := uvm.Program{Contract: ir.Contract, Functions: map[string]uvm.Function{}, ABI: uvm.ABI{Contract: ir.Contract, Events: append([]string(nil), ir.Events...), Compiler: "logix-go/0.2"}}
	for _, fn := range ir.Functions {
		out := uvm.Function{Name: fn.Name, Permission: fn.Permission}
		out.Parameters = append(out.Parameters, fn.Parameters...)
		p.ABI.Functions = append(p.ABI.Functions, uvm.ABIFunction{Name: fn.Name, Parameters: append([]string(nil), out.Parameters...), Permission: fn.Permission})
		returned := false
		for _, s := range fn.Body {
			if s.Kind == "return" {
				out.Code = append(out.Code, uvm.Instruction{Op: uvm.OpReturn})
				returned = true
				continue
			}
			if s.Kind == "emit" {
				if s.Value.Number != nil {
					out.Code = append(out.Code, uvm.Instruction{Op: uvm.OpPush, Int: *s.Value.Number})
				} else {
					out.Code = append(out.Code, uvm.Instruction{Op: uvm.OpLoadArg, Operand: s.Value.Identifier})
				}
				out.Code = append(out.Code, uvm.Instruction{Op: uvm.OpEmit, Operand: s.Key})
				continue
			}
			if s.Operator == "+=" || s.Operator == "-=" {
				out.Code = append(out.Code, uvm.Instruction{Op: uvm.OpLoadState, Operand: s.Key})
			}
			if s.Value.Number != nil {
				out.Code = append(out.Code, uvm.Instruction{Op: uvm.OpPush, Int: *s.Value.Number})
			} else {
				out.Code = append(out.Code, uvm.Instruction{Op: uvm.OpLoadArg, Operand: s.Value.Identifier})
			}
			if s.Operator == "+=" {
				out.Code = append(out.Code, uvm.Instruction{Op: uvm.OpAdd})
			}
			if s.Operator == "-=" {
				out.Code = append(out.Code, uvm.Instruction{Op: uvm.OpSub})
			}
			out.Code = append(out.Code, uvm.Instruction{Op: uvm.OpStoreState, Operand: s.Key})
		}
		if !returned {
			out.Code = append(out.Code, uvm.Instruction{Op: uvm.OpReturn})
		}
		p.Functions[fn.Name] = out
	}
	return p, nil
}
