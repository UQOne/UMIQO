package api

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/logix/uvm"
)

const activityMaxBlocksPerPage = 12

type activityCursor struct {
	Height uint64
	Offset uint64
}

func encodeActivityCursor(cursor activityCursor) string {
	if cursor.Height == 0 {
		return ""
	}
	value := "v1:" + strconv.FormatUint(cursor.Height, 10) + ":" + strconv.FormatUint(cursor.Offset, 10)
	return base64.RawURLEncoding.EncodeToString([]byte(value))
}

func decodeActivityCursor(value string, head uint64) (activityCursor, error) {
	if value == "" {
		return activityCursor{Height: head}, nil
	}
	invalid := errors.New("invalid activity cursor")
	if len(value) > 128 {
		return activityCursor{}, invalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return activityCursor{}, invalid
	}
	parts := strings.Split(string(raw), ":")
	heightValue, offsetValue := string(raw), "0"
	if len(parts) != 1 {
		if len(parts) != 3 || parts[0] != "v1" {
			return activityCursor{}, invalid
		}
		heightValue, offsetValue = parts[1], parts[2]
	}
	height, heightErr := strconv.ParseUint(heightValue, 10, 64)
	offset, offsetErr := strconv.ParseUint(offsetValue, 10, 64)
	if heightErr != nil || offsetErr != nil || height == 0 || height > head {
		return activityCursor{}, invalid
	}
	return activityCursor{Height: height, Offset: offset}, nil
}

func activityExecutionEffect(tx core.Transaction, direction string, receipt uvm.Receipt, found bool) (string, any, any) {
	if !found {
		return "FINALIZED", nil, nil
	}
	status := "FINALIZED"
	if !receipt.Success {
		status = "FAILED"
	}
	var appliedAmount any
	if tx.Kind == core.TxTransfer && tx.Transfer != nil {
		appliedAmount = "0"
		if receipt.Success && !receipt.Duplicate && direction != "SELF" {
			appliedAmount = strconv.FormatUint(tx.Transfer.Amount, 10)
		}
	}
	return status, receipt.Success, appliedAmount
}

func (s *Server) accountActivity(w http.ResponseWriter, r *http.Request) {
	address, err := decodeAddress(r.PathValue("address"))
	if err != nil {
		fail(w, 400, err)
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 100 {
		limit = 25
	}
	scanBlocks := activityMaxBlocksPerPage
	if value := r.URL.Query().Get("scan_blocks"); value != "" {
		requested, parseErr := strconv.Atoi(value)
		if parseErr != nil || requested < 1 || requested > 512 {
			fail(w, http.StatusBadRequest, errors.New("scan_blocks must be between 1 and 512"))
			return
		}
		scanBlocks = requested
	}
	start, err := decodeActivityCursor(r.URL.Query().Get("cursor"), s.node.Store.Height())
	if err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	items := []map[string]any{}
	next := start
	scannedBlocks := 0
	lastScannedHeight := uint64(0)
	for next.Height > 0 && len(items) < limit && scannedBlocks < scanBlocks {
		if r.Context().Err() != nil {
			return
		}
		height := next.Height
		block, readErr := s.node.Store.Block(height)
		if readErr != nil {
			fail(w, http.StatusServiceUnavailable, errors.New("account activity block history temporarily unavailable"))
			return
		}
		if next.Offset > uint64(len(block.Transactions)) {
			fail(w, http.StatusBadRequest, errors.New("invalid activity cursor position"))
			return
		}
		scannedBlocks++
		lastScannedHeight = height
		offset := int(next.Offset)
		next = activityCursor{Height: height - 1}
		var receiptBlockHash core.Hash
		receiptBlockHashed := false
		for position := offset; position < len(block.Transactions); position++ {
			tx := block.Transactions[position]
			isSender := string(tx.SenderAccountID) == string(address)
			isRecipient := tx.Kind == core.TxTransfer && tx.Transfer != nil && string(tx.Transfer.Recipient) == string(address)
			payment := finalizedPayment(tx)
			if payment != nil {
				isSender = payment.Sender == r.PathValue("address")
				isRecipient = payment.Recipient == r.PathValue("address")
			}
			if !isSender && !isRecipient {
				continue
			}
			kind := "PUBLIC"
			direction := "OUT"
			var amount any
			var asset any
			if tx.Kind == core.TxPrivate {
				kind = "PRIVATE"
			} else if tx.Kind == core.TxTransfer || payment != nil {
				kind = "TRANSFER"
				if payment != nil {
					amount = payment.Amount
				} else {
					amount = strconv.FormatUint(tx.Transfer.Amount, 10)
				}
				asset = core.NativeAssetUMIQ
				if isRecipient && isSender {
					direction = "SELF"
				} else if isRecipient {
					direction = "IN"
				}
			}
			var receipt uvm.Receipt
			found := false
			if s.node.Engine != nil {
				if !receiptBlockHashed {
					receiptBlockHash = block.Hash()
					receiptBlockHashed = true
				}
				receipt, found = s.node.Engine.Receipt(receiptBlockHash, position)
			}
			status, executionSuccess, appliedAmount := activityExecutionEffect(tx, direction, receipt, found)
			if payment != nil {
				if !found || !matchesPayment(payment, receipt) {
					continue
				}
				appliedAmount = payment.Amount
				if direction == "SELF" {
					appliedAmount = "0"
				}
			}
			items = append(items, map[string]any{
				"tx_hash": tx.ID().String(), "type": kind, "direction": direction, "amount": amount, "asset": asset,
				"status": status, "finalized": true, "execution_success": executionSuccess, "applied_amount": appliedAmount,
				"block_height": height, "timestamp": block.Header.Timestamp.Unix(),
			})
			if len(items) == limit {
				if position+1 < len(block.Transactions) {
					next = activityCursor{Height: height, Offset: uint64(position + 1)}
				}
				break
			}
		}
	}
	respond(w, 200, map[string]any{
		"items": items, "cursor": encodeActivityCursor(next), "scanned_blocks": scannedBlocks,
		"from_height": start.Height, "to_height": lastScannedHeight, "history_complete": next.Height == 0,
	})
}
