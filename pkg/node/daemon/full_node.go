package daemon

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"

	"github.com/UQOne/UMIQO/pkg/core/genesis"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

func checkFullDirectory(dir string) error {
	for _, name := range []string{"validator.key", "rollout-instance.json"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			return errors.New("use a separate full-node data directory")
		}
	}
	if !hasFullIdentity(dir) {
		if _, e := os.Stat(filepath.Join(dir, "consensus")); !errors.Is(e, os.ErrNotExist) {
			return errors.New("existing consensus data requires its original node directory and identity")
		}
	}
	return nil
}

func peerIdentity(dir string, d genesis.Document) (signing.PrivateKey, error) {
	path := filepath.Join(dir, "peer.key")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		if err = os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
		raw, err = signing.GenerateSHA3()
		if err != nil {
			return nil, err
		}
		defer clear(raw)
		f, e := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if e != nil {
			return nil, e
		}
		if _, err = f.Write(raw); err == nil {
			err = f.Sync()
		}
		if e = f.Close(); err == nil {
			err = e
		}
	}
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	key, err := signing.ParsePrivate(raw)
	if err != nil {
		return nil, err
	}
	id := signing.Public(key)
	if !signing.ValidAuthority(id) || !signing.IsHybrid(id) {
		return nil, errors.New("hybrid peer identity required")
	}
	for _, v := range d.Consensus.Validators {
		if bytes.Equal(id, v.ConsensusKey) {
			return nil, errors.New("validator key cannot be reused as a full-node identity")
		}
	}
	for _, k := range d.Consensus.Governance.Keys {
		if bytes.Equal(id, k) {
			return nil, errors.New("governance key cannot be reused as a full-node identity")
		}
	}
	return key, nil
}

func readOnlyAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "full node: read only", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func hasFullIdentity(dir string) bool {
	for _, file := range []string{"peer.key", "stake-wallet.id"} {
		if _, err := os.Lstat(filepath.Join(dir, file)); !errors.Is(err, os.ErrNotExist) {
			return true
		}
	}
	return false
}

func pinStakeWallet(dir string, key signing.PrivateKey, d genesis.Document) error {
	id := signing.Public(key)
	for _, v := range d.Consensus.Validators {
		if bytes.Equal(id, v.ConsensusKey) {
			return errors.New("validator key cannot be used as full node wallet")
		}
	}
	for _, v := range d.Consensus.Governance.Keys {
		if bytes.Equal(id, v) {
			return errors.New("governance key cannot be used as full node wallet")
		}
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	path := filepath.Join(dir, "stake-wallet.id")
	encoded := hex.EncodeToString(id) + "\n"
	raw, err := os.ReadFile(path)
	if err == nil {
		if string(raw) != encoded {
			return errors.New("different wallet for this data directory")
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
	if _, err = f.WriteString(encoded); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	return err
}
