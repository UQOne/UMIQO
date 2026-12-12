package daemon

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/UQOne/UMIQO/pkg/api"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/node"
	"github.com/UQOne/UMIQO/pkg/node/pair"
	"github.com/UQOne/UMIQO/pkg/p2p"
)

func waitPairRole(ctx context.Context, n *node.Node, cfg p2p.TCPConfig, public string) (signing.PrivateKey, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cfg.SyncFollower = true
	cfg.NodeID = hex.EncodeToString(signing.Public(cfg.IdentityKey))
	transport, e := p2p.NewTCP(cfg, p2p.TCPHandlers{
		OnTransaction:     n.AcceptTransaction,
		Height:            n.Store.Height,
		OnFinalizedFrom:   n.EnqueueFinalizedFrom,
		OnFinalizedRange:  n.EnqueueFinalizedRange,
		OnFinalizedTarget: n.ObserveFinalizedCatchupTarget,
		FinalizedFrom:     n.FinalizedFrom,
	})
	if e != nil {
		return nil, e
	}
	n.SetNetwork(transport)
	if e = n.StartConsensusReactor(ctx); e != nil {
		return nil, e
	}
	if e = transport.Start(ctx); e != nil {
		return nil, e
	}
	defer transport.Close()
	srv := &http.Server{
		Addr:              public,
		Handler:           api.NewPublicWithTasks(n, nil).Handler(),
		ReadHeaderTimeout: 4 * time.Second,
		ReadTimeout:       8 * time.Second,
		WriteTimeout:      12 * time.Second,
	}
	defer srv.Close()
	pipe := os.Stdout
	os.Stdout = os.Stderr
	ready := make(chan error, 1)
	go func() { ready <- srv.ListenAndServe() }()
	type answer struct {
		k signing.PrivateKey
		e error
	}
	key := make(chan answer, 1)
	go func() { k, e := pair.Attach(os.Stdin, pipe); key <- answer{k, e} }()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case e := <-ready:
		return nil, e
	case a := <-key:
		if a.e != nil {
			return nil, a.e
		}
		stop, done := context.WithTimeout(ctx, 2*time.Second)
		defer done()
		if e = srv.Shutdown(stop); e != nil {
			return nil, e
		}
		if e = <-ready; !errors.Is(e, http.ErrServerClosed) {
			return nil, e
		}
		return a.k, nil
	}
}
