package daemon

import (
	"encoding/hex"
	"encoding/json"
	"os"

	"github.com/UQOne/UMIQO/pkg/consensus"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

type validatorJSON struct {
	PublicKey string `json:"public_key"`
	Stake     uint64 `json:"stake"`
}

func loadValidators(path string, key signing.PrivateKey) ([]consensus.Validator, error) {
	if path == "" {
		return []consensus.Validator{{ID: signing.Public(key), Stake: 1}}, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var config []validatorJSON
	if err = json.Unmarshal(raw, &config); err != nil {
		return nil, err
	}
	out := make([]consensus.Validator, 0, len(config))
	for _, entry := range config {
		id, err := hex.DecodeString(entry.PublicKey)
		if err != nil {
			return nil, err
		}
		out = append(out, consensus.Validator{ID: id, Stake: entry.Stake})
	}
	return out, nil
}
