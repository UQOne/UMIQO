package pair

import (
	"bytes"
	"crypto"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/UQOne/UMIQO/pkg/core"
	"github.com/UQOne/UMIQO/pkg/core/signing"
)

const maxMessage = 32 << 20

type PipeKey struct {
	mu  sync.Mutex
	id  []byte
	in  io.Reader
	out io.Writer
}

func Attach(in io.Reader, out io.Writer) (*PipeKey, error) {
	k := &PipeKey{id: make([]byte, signing.HybridPublicSize), in: in, out: out}
	if _, err := io.ReadFull(in, k.id); err != nil || !signing.ValidAuthority(k.id) {
		return nil, errors.New("bad signer handshake")
	}
	return k, nil
}
func (k *PipeKey) Public() crypto.PublicKey {
	if k == nil {
		return nil
	}
	return bytes.Clone(k.id)
}
func (k *PipeKey) SignUMIQO(msg []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if len(msg) == 0 || len(msg) > maxMessage {
		return nil, errors.New("invalid slot message length")
	}
	buf := binary.BigEndian.AppendUint32(nil, uint32(len(msg)))
	if n, e := k.out.Write(append(buf, msg...)); e != nil || n != len(buf)+len(msg) {
		return nil, errors.New("slot signer closed")
	}
	sig := make([]byte, signing.HybridSignatureSize)
	if _, e := io.ReadFull(k.in, sig); e != nil || !signing.Verify(k.id, msg, sig) {
		return nil, errors.New("missing or invalid slot signature")
	}
	return sig, nil
}

func serve(k signing.PrivateKey, r io.Reader, w io.Writer) error {
	if _, err := w.Write(signing.Public(k)); err != nil {
		return err
	}
	for {
		var n uint32
		if e := binary.Read(r, binary.BigEndian, &n); e != nil {
			return e
		}
		if n == 0 || n > maxMessage {
			return errors.New("invalid request")
		}
		msg := make([]byte, n)
		if _, e := io.ReadFull(r, msg); e != nil {
			return e
		}
		sig, e := signing.Sign(k, msg)
		if e != nil {
			return e
		}
		if n, e := w.Write(sig); e != nil {
			return e
		} else if n != len(sig) {
			return io.ErrShortWrite
		}
	}
}

func save(path string, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".pair-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(b); e == nil {
		e = f.Sync()
	}
	if err := f.Close(); e == nil {
		e = err
	}
	if e != nil {
		return e
	}
	return durableReplace(f.Name(), path)
}

type Fence struct {
	lock *os.File
	mu   sync.Mutex
	path string
	head checkpoint
}
type checkpoint struct {
	ID     string
	Height uint64
	Hash   core.Hash
}

func OpenFence(dir, id string) (*Fence, error) {
	if e := os.MkdirAll(dir, 0700); e != nil {
		return nil, e
	}
	l, e := acquireLock(filepath.Join(dir, "worker.lock"))
	if e != nil {
		return nil, e
	}
	f := &Fence{lock: l, path: filepath.Join(dir, "checkpoint.json")}
	b, e := os.ReadFile(f.path)
	if errors.Is(e, os.ErrNotExist) {
		f.head.ID = id
		e = save(f.path, f.head)
	} else if e == nil {
		if e = core.DecodeStrictJSON(b, &f.head); e == nil && f.head.ID != id {
			e = fmt.Errorf("slot identity mismatch")
		}
	}
	if e != nil {
		l.Close()
		return nil, e
	}
	return f, nil
}
func (f *Fence) Close() { f.lock.Close() }
func (f *Fence) Check(get func(uint64) (core.Block, error)) error {
	if f.head.Height == 0 {
		return nil
	}
	b, e := get(f.head.Height)
	if e != nil || b.Hash() != f.head.Hash {
		return fmt.Errorf("slot requires certified history through %d", f.head.Height)
	}
	return nil
}

func (f *Fence) BeforePrune(h uint64, hash core.Hash) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if h <= f.head.Height {
		return nil
	}
	next := checkpoint{f.head.ID, h, hash}
	if e := save(f.path, next); e != nil {
		return e
	}
	f.head = next
	return nil
}
