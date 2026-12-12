package stakewallet

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"time"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/term"
)

const maxSize = 16384

var ErrInvalid = errors.New("cannot unlock encrypted hybrid wallet, check password, network and backup")

type backup struct {
	Version int    `json:"version"`
	Network string `json:"network_id"`
	Chain   string `json:"chain_context"`
	Scheme  string `json:"auth_scheme"`
	Account []byte `json:"account_id"`
	KDF     struct {
		Name       string
		Iterations int
		Salt       []byte
	} `json:"kdf"`
	Cipher struct {
		Name string
		IV   []byte
	} `json:"cipher"`
	Ciphertext []byte `json:"ciphertext"`
	Public     []byte `json:"publicKey"`
	Address    string `json:"address"`
	Created    string `json:"createdAt"`
}
type Guard struct {
	path   string
	digest [32]byte
}

func readEncrypted(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxSize {
		return nil, ErrInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, ErrInvalid
	}
	defer f.Close()
	now, err := f.Stat()
	if err != nil || !os.SameFile(info, now) || !now.Mode().IsRegular() {
		return nil, ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxSize+1))
	if err != nil || len(raw) > maxSize {
		return nil, ErrInvalid
	}
	return raw, nil
}
func unlock(raw, password []byte, network string, chain core.Hash) (signing.PrivateKey, error) {
	var b backup
	if len(raw) > maxSize || len(password) == 0 || len(password) > 4096 || core.DecodeStrictJSON(raw, &b) != nil ||
		b.Version != 2 || b.Scheme != "Ed25519+ML-DSA-65" ||
		b.Network != "" && b.Network != network || b.Chain != "" && b.Chain != chain.String() ||
		b.KDF.Name != "PBKDF2-SHA256" || b.KDF.Iterations < 100000 || b.KDF.Iterations > 2000000 ||
		len(b.KDF.Salt) < 16 || len(b.KDF.Salt) > 64 || b.Cipher.Name != "AES-256-GCM" || len(b.Cipher.IV) != 12 ||
		!signing.IsHybrid(b.Public) || (len(b.Ciphertext) != 52 && len(b.Ciphertext) != 84) {
		return nil, ErrInvalid
	}
	aesKey := pbkdf2.Key(password, b.KDF.Salt, b.KDF.Iterations, 32, sha256.New)
	defer clear(aesKey)
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, ErrInvalid
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrInvalid
	}
	plain, err := gcm.Open(nil, b.Cipher.IV, b.Ciphertext, []byte("umiqo-wallet-v1"))
	if err != nil {
		return nil, ErrInvalid
	}
	defer clear(plain)
	key, err := signing.ParsePrivate(plain)
	if err != nil || !bytes.Equal(signing.Public(key), b.Public) {
		return nil, ErrInvalid
	}
	owner, err := core.UserAccountID(signing.Public(key))
	if err != nil || b.Account != nil && !bytes.Equal(owner.Binary(), b.Account) {
		return nil, ErrInvalid
	}
	address, err := owner.Address()
	if err != nil || address != b.Address {
		return nil, ErrInvalid
	}
	return key, nil
}
func passwordFromInput(pipe bool) ([]byte, error) {
	if !pipe {
		fd := int(os.Stdin.Fd())
		if !term.IsTerminal(fd) {
			return nil, errors.New("interactive terminal required to unlock the stake wallet")
		}
		fmt.Fprint(os.Stderr, "Local stake wallet password: ")
		secret, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		return secret, err
	}
	info, err := os.Stdin.Stat()
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		return nil, errors.New("wallet password input requires a private pipe")
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 4099))
	if err != nil || len(raw) >= 4099 {
		clear(raw)
		return nil, ErrInvalid
	}
	return bytes.TrimSuffix(bytes.TrimSuffix(raw, []byte("\n")), []byte("\r")), nil
}
func Open(path string, pipe bool, network string, chain core.Hash) (signing.PrivateKey, *Guard, error) {
	raw, err := readEncrypted(path)
	if err != nil {
		return nil, nil, err
	}
	defer clear(raw)
	password, err := passwordFromInput(pipe)
	defer clear(password)
	if err != nil {
		return nil, nil, err
	}
	key, err := unlock(raw, password, network, chain)
	if err != nil {
		return nil, nil, err
	}
	return key, &Guard{path: path, digest: sha256.Sum256(raw)}, nil
}
func (g *Guard) present() bool {
	raw, err := readEncrypted(g.path)
	defer clear(raw)
	return err == nil && sha256.Sum256(raw) == g.digest
}

func (g *Guard) Watch(ctx context.Context, cancel context.CancelFunc) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if !g.present() {
				log.Print("encrypted stake wallet unavailable or changed, shutting down")
				cancel()
				return
			}
		}
	}
}
