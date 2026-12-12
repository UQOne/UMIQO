package scheduler

import (
	"context"
	"errors"
	"time"

	"github.com/UQOne/UMIQO/pkg/node"
	"github.com/UQOne/UMIQO/pkg/node/autonomous"
)

type Scheduler struct {
	Node            *node.Node
	BlockInterval   time.Duration
	ProposalTimeout time.Duration
	MaxBlockTxs     int
	Autonomous      *autonomous.Runner
	OnError         func(error)
}

type pacemakerDeadline struct {
	token node.PacemakerToken
	at    time.Time
}

func (d *pacemakerDeadline) renew(token node.PacemakerToken, now time.Time, timeout time.Duration, fired bool) bool {
	if !fired && token == d.token {
		return false
	}
	d.token, d.at = token, now.Add(timeout)
	return true
}

func (s Scheduler) Run(ctx context.Context) error {
	if s.BlockInterval <= 0 {
		s.BlockInterval = 2 * time.Second
	}
	roundTimeout := s.BlockInterval
	if roundTimeout < 5*time.Second {
		roundTimeout = 5 * time.Second
	}
	s.Node.SetRoundTimeout(roundTimeout)
	deadline := pacemakerDeadline{token: s.Node.PacemakerToken(), at: time.Now().Add(s.BlockInterval)}
	timer := time.NewTimer(time.Until(deadline.at))
	defer timer.Stop()
	resetTimeout := func(fired bool) {
		token := s.Node.PacemakerToken()
		if !deadline.renew(token, time.Now(), s.timeout(token, roundTimeout), fired) {
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(time.Until(deadline.at))
	}
	produce := func(token *node.PacemakerToken) {
		if s.Autonomous != nil {
			if err := s.Autonomous.Tick(ctx, nil); err != nil && s.OnError != nil {
				s.OnError(err)
			}
		}
		var err error
		if token == nil {
			_, err = s.Node.ProduceReady(ctx, s.MaxBlockTxs)
		} else {
			_, err = s.Node.ProduceFromPacemaker(ctx, s.MaxBlockTxs, *token)
		}
		if err != nil && !errors.Is(err, node.ErrNotProposer) && !errors.Is(err, node.ErrProductionPaused) && !errors.Is(err, node.ErrRoundAlreadyActive) && !errors.Is(err, node.ErrProposalReadinessPending) && !errors.Is(err, node.ErrProductionInFlight) && !errors.Is(err, node.ErrStalePacemaker) && !errors.Is(err, node.ErrHeightFinalizing) && !errors.Is(err, node.ErrEmptyBlockDeferred) && s.OnError != nil {
			s.OnError(err)
		}
	}
	for {
		select {
		case <-s.Node.FinalizedSignal():
			produce(nil)
			resetTimeout(false)
			continue
		default:
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			fired := deadline.token
			produce(&fired)
			resetTimeout(true)
		case <-s.Node.FinalizedSignal():
			produce(nil)
			resetTimeout(false)
		case <-s.Node.ProductionSignal():
			produce(nil)
			resetTimeout(false)
		case <-s.Node.ConsensusProgress():
			resetTimeout(false)
		}
	}
}

func (s Scheduler) timeout(t node.PacemakerToken, normal time.Duration) time.Duration {
	if t.Step != "PROPOSE" || s.ProposalTimeout < 500*time.Millisecond || s.ProposalTimeout >= normal {
		return normal
	}
	d := s.ProposalTimeout
	for i := uint32(1); i < t.Round && d < normal; i++ {
		if d > normal/2 {
			return normal
		}
		d *= 2
	}
	return d
}
