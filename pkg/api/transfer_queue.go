package api

import (
	"context"
	"encoding/base64"
	"errors"
	"time"

	"github.com/UQOne/UMIQO/pkg/block"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

func hybridTransferWindow(limits block.Limits) int {
	byBytes := limits.MaxBytes / base64.StdEncoding.EncodedLen(signing.HybridSignatureSize)
	byUnits := limits.MaxExecutionUnits / block.NativeTransferExecutionUnits
	return max(1, 3*int(min(uint64(byBytes), byUnits)))
}

var errTransferQueueBusy = errors.New("public transfer queue is busy")

func (s *Server) waitForTransferRoom(ctx context.Context) error {
	return s.waitForTransferRoomAt(ctx, s.transferWindow)
}

func (s *Server) waitForTransferRoomAt(ctx context.Context, limit int) error {
	changed := s.node.Pool.SpaceChanged(limit)
	if changed == nil {
		return ctx.Err()
	}
	select {
	case s.transferWaiters <- struct{}{}:
		defer func() { <-s.transferWaiters }()
	default:
		return errTransferQueueBusy
	}
	timer := time.NewTimer(500 * time.Millisecond)
	defer timer.Stop()
	for changed != nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return ctx.Err()
		case <-changed:
			changed = s.node.Pool.SpaceChanged(limit)
		}
	}
	return ctx.Err()
}
