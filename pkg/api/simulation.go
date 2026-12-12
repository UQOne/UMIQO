package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"

	"github.com/UQOne/UMIQO/pkg/block"
	"github.com/UQOne/UMIQO/pkg/core"
)

type simulationInt int64

func (n *simulationInt) UnmarshalJSON(raw []byte) error {
	value := string(raw)
	if len(raw) > 0 && raw[0] == '"' {
		if err := json.Unmarshal(raw, &value); err != nil {
			return err
		}
	}
	if !regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`).MatchString(value) {
		return errors.New("args must contain int64 integers or decimal strings")
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return err
	}
	*n = simulationInt(parsed)
	return nil
}

type callInput struct {
	Contract          string          `json:"contract"`
	Method            string          `json:"method"`
	Args              []simulationInt `json:"args,omitempty"`
	ExecutionLimit    *uint64         `json:"execution_limit,omitempty"`
	ExpectedStateRoot string          `json:"expected_state_root,omitempty"`
}
type estimateInput struct {
	Kind     string     `json:"kind"`
	Call     *callInput `json:"call,omitempty"`
	Transfer *struct {
		Sender    string `json:"sender"`
		Recipient string `json:"recipient"`
		Amount    string `json:"amount"`
	} `json:"transfer,omitempty"`
	ExpectedStateRoot string `json:"expected_state_root,omitempty"`
}

var simulationIdentifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
var simulationRoot = regexp.MustCompile(`^[a-f0-9]{64}$`)

func decodeSimulation(w http.ResponseWriter, r *http.Request, out any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		fail(w, 400, errors.New("invalid simulation JSON (maximum 16384 bytes; unknown fields forbidden)"))
		return false
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		fail(w, 400, errors.New("exactly one JSON object required"))
		return false
	}
	return true
}
func (in callInput) validate() error {
	if !simulationIdentifier.MatchString(in.Contract) || !simulationIdentifier.MatchString(in.Method) || len(in.Args) > 64 {
		return errors.New("contract/method identifiers required; at most 64 int64 args")
	}
	if in.ExecutionLimit != nil && (*in.ExecutionLimit < 1 || *in.ExecutionLimit > block.MaxSimulationUnits) {
		return errors.New("execution_limit must be 1..100000")
	}
	if in.ExpectedStateRoot != "" && !simulationRoot.MatchString(in.ExpectedStateRoot) {
		return errors.New("invalid expected_state_root")
	}
	return nil
}
func (in callInput) coreCall() (core.PublicCall, uint64) {
	args := make([]int64, len(in.Args))
	for i, n := range in.Args {
		args[i] = int64(n)
	}
	limit := uint64(0)
	if in.ExecutionLimit != nil {
		limit = *in.ExecutionLimit
	}
	return core.PublicCall{Contract: in.Contract, Method: in.Method, Args: args}, limit
}
func (s *Server) enterSimulation(w http.ResponseWriter) bool {
	select {
	case s.simulations <- struct{}{}:
		return true
	default:
		w.Header().Set("Retry-After", "1")
		fail(w, 429, errors.New("simulation capacity busy"))
		return false
	}
}
func simulationError(w http.ResponseWriter, err error) {
	if errors.Is(err, block.ErrSimulationInput) {
		fail(w, 400, err)
		return
	}
	w.Header().Set("Retry-After", "1")
	fail(w, 503, errors.New("simulation checkpoint unavailable; retry later"))
}
func (s *Server) callContract(w http.ResponseWriter, r *http.Request) {
	var input callInput
	if !decodeSimulation(w, r, &input) {
		return
	}
	if err := input.validate(); err != nil {
		fail(w, 400, err)
		return
	}
	if !s.enterSimulation(w) {
		return
	}
	defer func() { <-s.simulations }()
	call, limit := input.coreCall()
	result, err := s.node.Engine.SimulateCall(r.Context(), call, limit)
	if err != nil {
		simulationError(w, err)
		return
	}
	if input.ExpectedStateRoot != "" && input.ExpectedStateRoot != result.StateRoot {
		fail(w, 409, errors.New("state checkpoint changed"))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, result)
}
func (s *Server) estimateFee(w http.ResponseWriter, r *http.Request) {
	var input estimateInput
	if !decodeSimulation(w, r, &input) {
		return
	}
	if input.ExpectedStateRoot != "" && !simulationRoot.MatchString(input.ExpectedStateRoot) {
		fail(w, 400, errors.New("invalid expected_state_root"))
		return
	}
	if input.Kind != "public" && input.Kind != "transfer" {
		fail(w, 400, errors.New("kind must be public or transfer; private/shielded/protocol simulation not supported"))
		return
	}
	var from core.AccountID
	var to []byte
	var amount uint64
	var err error
	if input.Kind == "public" {
		if input.Call == nil || input.Transfer != nil {
			fail(w, 400, errors.New("public requires call only"))
			return
		}
		if err = input.Call.validate(); err != nil {
			fail(w, 400, err)
			return
		}
		if input.Call.ExpectedStateRoot != "" {
			fail(w, 400, errors.New("use top-level expected_state_root for fee estimates"))
			return
		}
	} else {
		if input.Transfer == nil || input.Call != nil {
			fail(w, 400, errors.New("transfer requires transfer only"))
			return
		}
		from, err = core.ParseAddress(input.Transfer.Sender)
		if err != nil {
			fail(w, 400, err)
			return
		}
		to, err = core.ParseTransferAddress(input.Transfer.Recipient)
		if err != nil {
			fail(w, 400, err)
			return
		}
		if !regexp.MustCompile(`^[1-9][0-9]{0,19}$`).MatchString(input.Transfer.Amount) {
			fail(w, 400, errors.New("amount must be a positive uint64 decimal string in atomic units"))
			return
		}
		amount, err = strconv.ParseUint(input.Transfer.Amount, 10, 64)
		if err != nil {
			fail(w, 400, err)
			return
		}
	}
	if !s.enterSimulation(w) {
		return
	}
	defer func() { <-s.simulations }()
	var result block.Simulation
	if input.Kind == "public" {
		call, limit := input.Call.coreCall()
		result, err = s.node.Engine.SimulateCall(r.Context(), call, limit)
	} else {
		result, err = s.node.Engine.SimulateTransfer(r.Context(), from.Binary(), to, amount)
	}
	if err != nil {
		simulationError(w, err)
		return
	}
	if input.ExpectedStateRoot != "" && input.ExpectedStateRoot != result.StateRoot {
		fail(w, 409, errors.New("state checkpoint changed"))
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, struct {
		block.Simulation
		Fee any `json:"fee"`
	}{result, map[string]any{"asset": "UMIQ", "decimals": 9, "estimated_fee": "0", "unit_price": "0", "model": "no-fee-debit-v1"}})
}
func (s *Server) contracts(w http.ResponseWriter, r *http.Request) {
	items, err := s.node.Engine.Contracts()
	if err != nil {
		simulationError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	respond(w, 200, map[string]any{"items": items, "max_execution_units": block.MaxSimulationUnits, "max_args": 64, "historical_state": false})
}
