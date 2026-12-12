package daemon

import (
	"context"
	"crypto/sha3"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"

	"github.com/UQOne/UMIQO/pkg/block"
	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/genesis"
	"github.com/UQOne/UMIQO/pkg/p2p"
)

func configureNodeGate(cfg *p2p.TCPConfig, doc genesis.Document, e *block.Engine, cancel context.CancelFunc) {
	if doc.Consensus == nil || doc.Consensus.Staking == nil {
		return
	}
	creator := ""
	if len(doc.Consensus.Validators) == 1 {
		creator = doc.Consensus.Validators[0].ValidatorID
	}
	cfg.UpgradeHash = sha3.Sum256(append([]byte("UMIQO_STAKED_P2P_50000\x00"), cfg.UpgradeHash[:]...))
	cfg.AuthorizeNode = func(key []byte) bool {
		return e.NodeAccess(creator, key)
	}
	cfg.OnNodeRevoked = func() {
		log.Print("node authorization lost at finalized height, stopping network services")
		cancel()
	}
}

func pinFollowerParent(dir string, cfg *stakingConfig) error {
	parent := cfg.upgrade.PreviousPin()
	if parent == (core.Hash{}) {
		return nil
	}
	path := filepath.Join(dir, "staking-execution-upgrade.pin")
	raw, err := os.ReadFile(path)
	if err == nil {
		if string(raw) != parent.String()+"\n" {
			return errors.New("incompatible staking parent")
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err = f.WriteString(parent.String() + "\n"); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	return err
}

func nodeGateHandler(t *p2p.TCP, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/admin/network/status" && !t.NodeAuthorized() {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "node unavailable: waiting for verified active stake and an authorized peer", http.StatusServiceUnavailable)
			return
		}
		next.ServeHTTP(w, r)
	})
}
