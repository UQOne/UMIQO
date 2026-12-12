package daemon

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/UQOne/UMIQO/pkg/block"
	"github.com/UQOne/UMIQO/pkg/core"
)

func loadStateUpgrades(path, pin string, chain core.Hash) (block.StateUpgrades, error) {
	var zero block.StateUpgrades
	if path == "" && pin == "" {
		return zero, nil
	}
	if path == "" || len(pin) != 64 {
		return zero, errors.New("state upgrade file and SHA-256 pin required together")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return zero, err
	}
	digest := sha256.Sum256(raw)
	if pin != hex.EncodeToString(digest[:]) {
		return zero, errors.New("state upgrade digest mismatch")
	}
	var spec struct {
		Chain    string `json:"chain_context"`
		Messages uint64 `json:"strict_messages_height"`
		Root     uint64 `json:"state_root_v2_height"`
		Binary   uint64 `json:"binary_blocks_height"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&spec); err != nil {
		return zero, err
	}
	if !json.Valid(raw) || spec.Chain != chain.String() || spec.Messages == 0 {
		return zero, errors.New("invalid or foreign state upgrade file")
	}
	u := block.StateUpgrades{Chain: chain, Messages: spec.Messages, RootV2: spec.Root, BinaryBlocks: spec.Binary}
	return u, u.Validate(chain)
}

func pinStateUpgrades(dir string, u block.StateUpgrades, head, delay uint64) error {
	var writes []struct{ path, value string }
	for _, stage := range []struct {
		name   string
		height uint64
	}{{"strict-messages", u.Messages}, {"state-root-v2", u.RootV2}, {"binary-blocks", u.BinaryBlocks}} {
		path := filepath.Join(dir, stage.name+".pin")
		value := fmt.Sprintf("%s/%s/%d\n", u.Chain.String(), stage.name, stage.height)
		raw, err := os.ReadFile(path)
		if err == nil {
			if stage.height == 0 || string(raw) != value {
				return fmt.Errorf("%s schedule differs from persisted pin", stage.name)
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if stage.height == 0 {
			continue
		}
		if stage.height <= head || stage.height-head < delay {
			return fmt.Errorf("new %s schedule must respect the activation delay and be in the future", stage.name)
		}
		writes = append(writes, struct{ path, value string }{path, value})
	}
	for _, w := range writes {
		f, err := os.OpenFile(w.path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, err = f.WriteString(w.value)
		if err == nil {
			err = f.Sync()
		}
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
	}
	return nil
}
