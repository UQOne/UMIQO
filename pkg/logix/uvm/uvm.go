package uvm

import (
	"errors"
	"fmt"
)

type Op byte

const (
	OpPush Op = iota + 1
	OpLoadArg
	OpLoadState
	OpStoreState
	OpAdd
	OpSub
	OpReturn
	OpCall
	OpEmit
)

type Instruction struct {
	Op       Op     `json:"op"`
	Int      int64  `json:"int,omitempty"`
	Operand  string `json:"operand,omitempty"`
	Contract string `json:"contract,omitempty"`
}
type Function struct {
	Name       string        `json:"name"`
	Parameters []string      `json:"parameters"`
	Code       []Instruction `json:"code"`
	Permission string        `json:"permission,omitempty"`
}
type Program struct {
	Contract  string              `json:"contract"`
	Functions map[string]Function `json:"functions"`
	ABI       ABI                 `json:"abi"`
}
type ABI struct {
	Contract  string        `json:"contract"`
	Functions []ABIFunction `json:"functions"`
	Events    []string      `json:"events,omitempty"`
	Compiler  string        `json:"compiler"`
}
type ABIFunction struct {
	Name       string   `json:"name"`
	Parameters []string `json:"parameters"`
	Permission string   `json:"permission,omitempty"`
}

type State interface {
	Get(string) int64
	Set(string, int64)
}

type ErrorCode string

const (
	ErrUnknownMethod   ErrorCode = "KVM_UNKNOWN_METHOD"
	ErrArguments       ErrorCode = "KVM_ARGUMENT_MISMATCH"
	ErrStack           ErrorCode = "KVM_STACK_UNDERFLOW"
	ErrUnits           ErrorCode = "KVM_EXECUTION_UNITS_EXCEEDED"
	ErrOpcode          ErrorCode = "KVM_INVALID_OPCODE"
	ErrNoReturn        ErrorCode = "KVM_NO_RETURN"
	ErrCallDepth       ErrorCode = "KVM_CALL_DEPTH_EXCEEDED"
	ErrUnknownContract ErrorCode = "KVM_UNKNOWN_CONTRACT"
)

type ExecutionError struct {
	Code   ErrorCode `json:"code"`
	Detail string    `json:"detail"`
}

func (e *ExecutionError) Error() string { return string(e.Code) + ": " + e.Detail }
func execError(code ErrorCode, format string, args ...any) *ExecutionError {
	return &ExecutionError{Code: code, Detail: fmt.Sprintf(format, args...)}
}

type Event struct {
	Contract string `json:"contract"`
	Name     string `json:"name"`
	Value    int64  `json:"value"`
}
type Receipt struct {
	Contract       string    `json:"contract"`
	Method         string    `json:"method"`
	Amount         string    `json:"amount,omitempty"`
	Fee            string    `json:"fee,omitempty"`
	Success        bool      `json:"success"`
	ReturnValue    int64     `json:"return_value"`
	ExecutionUnits uint64    `json:"execution_units"`
	ResourceLimit  uint64    `json:"resource_limit,omitempty"`
	ErrorCode      ErrorCode `json:"error_code,omitempty"`
	Error          string    `json:"error,omitempty"`
	Events         []Event   `json:"events,omitempty"`
	Duplicate      bool      `json:"duplicate,omitempty"`
}

type VM struct {
	ExecutionUnitLimit uint64
	MaxCallDepth       int
}

func New(limit uint64) *VM { return &VM{ExecutionUnitLimit: limit, MaxCallDepth: 32} }

func (v *VM) Execute(program Program, method string, args []int64, state State) (int64, uint64, error) {
	receipt := v.ExecuteReceipt(program, method, args, state, nil)
	if !receipt.Success {
		return 0, receipt.ExecutionUnits, errors.New(receipt.Error)
	}
	return receipt.ReturnValue, receipt.ExecutionUnits, nil
}

func (v *VM) ExecuteReceipt(program Program, method string, args []int64, state State, programs map[string]Program) Receipt {
	if programs == nil {
		programs = map[string]Program{program.Contract: program}
	} else {
		copyOf := make(map[string]Program, len(programs)+1)
		for k, p := range programs {
			copyOf[k] = p
		}
		copyOf[program.Contract] = program
		programs = copyOf
	}
	overlay := &stateOverlay{base: state, writes: map[string]int64{}}
	units := uint64(0)
	events := []Event{}
	value, err := v.execute(program, method, args, overlay, programs, &units, &events, 0)
	receipt := Receipt{Contract: program.Contract, Method: method, ReturnValue: value, ExecutionUnits: units, Events: events, Success: err == nil}
	if err != nil {
		receipt.Error = err.Error()
		var executionErr *ExecutionError
		if errors.As(err, &executionErr) {
			receipt.ErrorCode = executionErr.Code
		}
		receipt.Events = nil
		return receipt
	}
	overlay.commit()
	return receipt
}

func (v *VM) execute(program Program, method string, args []int64, state State, programs map[string]Program, units *uint64, events *[]Event, depth int) (int64, error) {
	if depth > v.MaxCallDepth {
		return 0, execError(ErrCallDepth, "depth %d", depth)
	}
	fn, ok := program.Functions[method]
	if !ok {
		return 0, execError(ErrUnknownMethod, "%s.%s", program.Contract, method)
	}
	if len(args) != len(fn.Parameters) {
		return 0, execError(ErrArguments, "want %d, got %d", len(fn.Parameters), len(args))
	}
	stack := make([]int64, 0, 8)
	pop := func() (int64, error) {
		if len(stack) == 0 {
			return 0, execError(ErrStack, "%s.%s", program.Contract, method)
		}
		x := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		return x, nil
	}
	for _, ins := range fn.Code {
		*units = *units + 1
		if *units > v.ExecutionUnitLimit {
			return 0, execError(ErrUnits, "limit %d", v.ExecutionUnitLimit)
		}
		switch ins.Op {
		case OpPush:
			stack = append(stack, ins.Int)
		case OpLoadArg:
			i := -1
			for n, name := range fn.Parameters {
				if name == ins.Operand {
					i = n
					break
				}
			}
			if i < 0 {
				return 0, execError(ErrArguments, "unknown argument %s", ins.Operand)
			}
			stack = append(stack, args[i])
		case OpLoadState:
			stack = append(stack, state.Get(program.Contract+"/"+ins.Operand))
		case OpStoreState:
			x, err := pop()
			if err != nil {
				return 0, err
			}
			state.Set(program.Contract+"/"+ins.Operand, x)
			stack = append(stack, x)
		case OpAdd, OpSub:
			b, err := pop()
			if err != nil {
				return 0, err
			}
			a, err := pop()
			if err != nil {
				return 0, err
			}
			if ins.Op == OpAdd {
				stack = append(stack, a+b)
			} else {
				stack = append(stack, a-b)
			}
		case OpCall:
			target, ok := programs[ins.Contract]
			if !ok {
				return 0, execError(ErrUnknownContract, "%s", ins.Contract)
			}
			if ins.Int < 0 || int(ins.Int) > len(stack) {
				return 0, execError(ErrArguments, "invalid call argument count %d", ins.Int)
			}
			callArgs := make([]int64, int(ins.Int))
			for i := len(callArgs) - 1; i >= 0; i-- {
				x, err := pop()
				if err != nil {
					return 0, err
				}
				callArgs[i] = x
			}
			result, err := v.execute(target, ins.Operand, callArgs, state, programs, units, events, depth+1)
			if err != nil {
				return 0, err
			}
			stack = append(stack, result)
		case OpEmit:
			x, err := pop()
			if err != nil {
				return 0, err
			}
			*events = append(*events, Event{Contract: program.Contract, Name: ins.Operand, Value: x})
			stack = append(stack, x)
		case OpReturn:
			if len(stack) == 0 {
				return 0, nil
			}
			return stack[len(stack)-1], nil
		default:
			return 0, execError(ErrOpcode, "opcode %d", ins.Op)
		}
	}
	return 0, execError(ErrNoReturn, "%s.%s", program.Contract, method)
}

type stateOverlay struct {
	base   State
	writes map[string]int64
}

func (s *stateOverlay) Get(key string) int64 {
	if v, ok := s.writes[key]; ok {
		return v
	}
	return s.base.Get(key)
}
func (s *stateOverlay) Set(key string, value int64) { s.writes[key] = value }
func (s *stateOverlay) commit() {
	for k, v := range s.writes {
		s.base.Set(k, v)
	}
}
