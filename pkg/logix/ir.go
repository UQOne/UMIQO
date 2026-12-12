package logix

import "fmt"

type ValueType string

const IntType ValueType = "int"

type IRValue struct {
	Type       ValueType `json:"type"`
	Identifier string    `json:"identifier,omitempty"`
	Number     *int64    `json:"number,omitempty"`
}
type IRStatement struct {
	Kind     string  `json:"kind"`
	Key      string  `json:"key,omitempty"`
	Operator string  `json:"operator,omitempty"`
	Value    IRValue `json:"value,omitempty"`
}
type IRFunction struct {
	Name       string        `json:"name"`
	Parameters []string      `json:"parameters"`
	Permission string        `json:"permission,omitempty"`
	Body       []IRStatement `json:"body"`
}
type IRProgram struct {
	Contract  string       `json:"contract"`
	Events    []string     `json:"events,omitempty"`
	Functions []IRFunction `json:"functions"`
}

func Lower(c Contract) (IRProgram, error) {
	if err := Check(c); err != nil {
		return IRProgram{}, err
	}
	ir := IRProgram{Contract: c.Name, Events: append([]string(nil), c.Events...)}
	for _, fn := range c.Functions {
		lowered := IRFunction{Name: fn.Name, Permission: fn.Permission}
		for _, p := range fn.Parameters {
			lowered.Parameters = append(lowered.Parameters, p.Name)
		}
		for _, s := range fn.Body {
			lowered.Body = append(lowered.Body, IRStatement{Kind: s.Kind, Key: s.Key, Operator: s.Operator, Value: IRValue{Type: IntType, Identifier: s.Value.Identifier, Number: s.Value.Number}})
		}
		ir.Functions = append(ir.Functions, lowered)
	}
	return ir, nil
}

func StaticExecutionUnits(ir IRProgram) (map[string]uint64, error) {
	out := map[string]uint64{}
	for _, fn := range ir.Functions {
		var units uint64
		returned := false
		for _, s := range fn.Body {
			if returned {
				return nil, fmt.Errorf("unreachable statement after return in %s", fn.Name)
			}
			switch s.Kind {
			case "return":
				units++
				returned = true
			case "emit":
				units += 2
			case "state":
				units += 2
				if s.Operator == "+=" || s.Operator == "-=" {
					units += 2
				}
			default:
				return nil, fmt.Errorf("unknown IR statement %q", s.Kind)
			}
		}
		if !returned {
			units++
		}
		out[fn.Name] = units
	}
	return out, nil
}
