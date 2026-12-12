package rollout

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

type Health struct {
	PID                 int
	ID, RPC, P2P, Chain string
	Ready               bool
}

type Instance struct {
	ID          string
	Boot        string
	Chain       string
	Binary      string
	PID         int
	ProofHeight uint64
}

func Marker(dir string) string         { return filepath.Join(dir, "rollout-instance.json") }
func StopPath(dir, boot string) string { return filepath.Join(dir, "rollout-stop-"+boot) }
func WriteNew(file string, value any) error {
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(raw); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	return err
}
func Managed(ctx context.Context, cancel context.CancelFunc, dir, id, chain string, proofHeight uint64) (func(), error) {
	path, err := os.Executable()
	if err != nil {
		return nil, err
	}
	hash, err := FileHash(path)
	if err != nil {
		return nil, err
	}
	var secret [24]byte
	if _, err = rand.Read(secret[:]); err != nil {
		return nil, err
	}
	i := Instance{id, hex.EncodeToString(secret[:]), chain, hash, os.Getpid(), proofHeight}
	if err = WriteNew(Marker(dir), i); err != nil {
		return nil, fmt.Errorf("managed instance already present or inaccessible: %w", err)
	}
	stop := StopPath(dir, i.Boot)
	go func() {
		timer := time.NewTicker(60 * time.Millisecond)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
				if _, err := os.Stat(stop); err == nil {
					cancel()
					return
				}
			}
		}
	}()
	return func() { cancel(); os.Remove(stop); os.Remove(Marker(dir)) }, nil
}
