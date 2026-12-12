package daemon

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/UQOne/UMIQO/pkg/api"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"github.com/UQOne/UMIQO/pkg/node/autonomous"
	"github.com/UQOne/UMIQO/pkg/node/internal/adminauth"
	"github.com/UQOne/UMIQO/pkg/node/rollout"
	"github.com/UQOne/UMIQO/pkg/node/scheduler"
	"github.com/UQOne/UMIQO/pkg/p2p"
)

func (d *service) serve(ctx context.Context, cancel context.CancelFunc, transport *p2p.TCP, gated bool) error {
	taskRegistry, err := autonomous.OpenRegistry(filepath.Join(d.cfg.DataDir, "autonomous", "tasks.json"))
	if err != nil {
		return err
	}
	if !d.cfg.FullNode {
		autonomousRunner := &autonomous.Runner{Registry: taskRegistry, Chain: autonomous.NodeChain{Node: d.node}, Key: d.key}
		go func() {
			s := scheduler.Scheduler{
				Node:            d.node,
				BlockInterval:   d.cfg.BlockTime,
				ProposalTimeout: d.cfg.ProposalTimeout,
				MaxBlockTxs:     d.cfg.MaxBlockTxs,
				Autonomous:      autonomousRunner,
				OnError:         func(err error) { log.Printf("scheduler: %v", err) },
			}
			_ = s.Run(ctx)
		}()
	}
	publicAPI := api.NewPublicWithTasks(d.node, taskRegistry)
	publicAPI.EnableFinalityAPI(d.cfg.FinalityAPIHeight)
	publicAPI.SetAllowedOrigins(strings.Split(d.cfg.CORSOrigins, ","))
	publicServer := &http.Server{
		Addr:              d.cfg.PublicAddr,
		Handler:           nodeGateHandler(transport, publicAPI.Handler()),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	adminToken, err := adminauth.LoadOrCreate(d.cfg.DataDir)
	if err != nil {
		return err
	}
	var rolloutStatus http.HandlerFunc
	if d.cfg.Managed {
		rolloutStatus = func(w http.ResponseWriter, r *http.Request) {
			ep := d.node.Engine.EpochState()
			committee, found := d.node.Engine.ValidatorSet(ep.CurrentEpoch)
			policyMatches := found && reflect.DeepEqual(committee.HybridGovernance, d.genesis.Consensus.SignaturePolicy())
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_ = json.NewEncoder(w).Encode(rollout.Health{
				PID:   os.Getpid(),
				ID:    hex.EncodeToString(signing.Public(d.key)),
				Chain: d.node.ChainContext.String(),
				RPC:   d.cfg.PublicAddr,
				P2P:   transport.Addr(),
				Ready: policyMatches && d.node.ReadyForTraffic() && ctx.Err() == nil,
			})
		}
	}
	adminHandler, err := api.NewAdminHandler(d.node, d.cfg.EnableProfiling, adminToken, rolloutStatus)
	if err != nil {
		return err
	}
	if d.cfg.FullNode {
		adminHandler = readOnlyAdmin(nodeGateHandler(transport, adminHandler))
	}
	adminServer := &http.Server{
		Addr:              d.cfg.AdminAddr,
		Handler:           adminHandler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	adminListener, err := net.Listen("tcp", d.cfg.AdminAddr)
	if err != nil {
		return err
	}
	serversStopped := make(chan struct{})
	go func() {
		defer close(serversStopped)
		<-ctx.Done()
		shutdownCtx, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		_ = publicServer.Shutdown(shutdownCtx)
		_ = adminServer.Shutdown(shutdownCtx)
	}()
	adminErrors := make(chan error, 1)
	go func() {
		serveErr := adminServer.Serve(adminListener)
		adminErrors <- serveErr
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			cancel()
		}
	}()
	role := "validator"
	if d.cfg.FullNode {
		role = "full node (non-voting), peer"
	}
	if d.cfg.FullNode && gated {
		if !transport.NodeAuthorized() {
			log.Print("waiting for verified wallet stake of 50000 UMIQ and authorized peers")
		}
	}
	fmt.Printf(
		"UMIQO node\nPublic RPC: http://%s\nAdmin RPC: http://%s\nP2P: %s\nheight: %d\n%s: %s\n",
		d.cfg.PublicAddr,
		d.cfg.AdminAddr,
		transport.Addr(),
		d.db.Height(),
		role,
		hex.EncodeToString(signing.Public(d.key)),
	)
	if err = publicServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		cancel()
		<-serversStopped
		return err
	}
	if adminErr := <-adminErrors; adminErr != nil && !errors.Is(adminErr, http.ErrServerClosed) {
		return adminErr
	}
	<-serversStopped
	if d.cfg.Managed {
		if err = d.node.Engine.SaveRecentReceipts(d.cfg.DataDir, d.key); err != nil {
			log.Printf("cannot cache recent RPC receipts: %v", err)
		}
	}
	if err = d.node.Engine.Checkpoint(); err != nil {
		log.Printf("shutdown checkpoint: %v", err)
	}
	if err = d.db.FlushCheckpoints(); err != nil {
		log.Printf("shutdown checkpoint: %v", err)
	}
	return nil
}
