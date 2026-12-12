package state

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"

	"github.com/UQOne/UMIQO/pkg/privacy/shielded"
)

const checkpointStateMagic = "UMIQOST1"

func (s *Store) WriteCheckpoint(w io.Writer) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	metadata, err := json.Marshal(s.snapshotLocked(false))
	if err != nil {
		return err
	}
	var failure error
	write := func(data []byte) {
		if failure == nil {
			var n int
			n, failure = w.Write(data)
			if failure == nil && n != len(data) {
				failure = io.ErrShortWrite
			}
		}
	}
	var buf [8]byte
	put := func(n uint64) { binary.BigEndian.PutUint64(buf[:], n); write(buf[:]) }
	write([]byte(checkpointStateMagic))
	put(uint64(len(metadata)))
	write(metadata)
	put(s.shieldedTree.Count())
	put(uint64(s.shieldedCiphertexts.Len()))
	put(uint64(s.shieldedNullifiers.Len()))
	s.shieldedCiphertexts.Range(func(_ int, data []byte) { put(uint64(len(data))); write(data) })
	s.shieldedTree.RangeLeaves(func(_ int, note shielded.Field) { write(note[:]) })
	s.shieldedNullifiers.Range(func(n [32]byte) { write(n[:]) })
	return failure
}

func ReadCheckpoint(reader io.Reader, size int64) (*Store, error) {
	r := &io.LimitedReader{R: reader, N: size}
	var word [8]byte
	get := func() (uint64, error) {
		_, err := io.ReadFull(r, word[:])
		return binary.BigEndian.Uint64(word[:]), err
	}
	if _, err := io.ReadFull(r, word[:]); err != nil || string(word[:]) != checkpointStateMagic {
		return nil, errors.New("invalid state checkpoint version")
	}
	metaSize, err := get()
	if err != nil || metaSize > uint64(max(r.N-24, 0)) || metaSize > uint64(int(^uint(0)>>1)) {
		return nil, errors.New("invalid state checkpoint metadata size")
	}
	metadata := make([]byte, int(metaSize))
	if _, err = io.ReadFull(r, metadata); err != nil {
		return nil, err
	}
	var in Snapshot
	if err = json.Unmarshal(metadata, &in); err != nil {
		return nil, err
	}
	if len(in.ShieldedNotes)+len(in.ShieldedCiphertexts)+len(in.ShieldedNullifiers) != 0 {
		return nil, errors.New("duplicate checkpoint history sections")
	}
	notes, err := get()
	if err != nil {
		return nil, err
	}
	ciphertexts, err := get()
	if err != nil {
		return nil, err
	}
	nullifiers, err := get()
	if err != nil {
		return nil, err
	}
	remaining := uint64(max(r.N, 0))
	if notes > 1<<shielded.TreeDepth || notes > remaining/32 || notes > uint64(int(^uint(0)>>1)) || nullifiers > notes || nullifiers > (remaining-notes*32)/32 || (ciphertexts != 0 && ciphertexts != notes) || ciphertexts > (remaining-notes*32-nullifiers*32)/9 {
		return nil, errors.New("invalid state checkpoint counts")
	}
	var ciphertext [shielded.MaxCiphertextBytes]byte
	readField := func(int) ([32]byte, error) { var f [32]byte; _, err := io.ReadFull(r, f[:]); return f, err }
	s, err := restoreSnapshot(in, int(notes), int(ciphertexts), int(nullifiers),
		func(i int) (shielded.Field, error) { f, err := readField(i); return shielded.Field(f), err },
		func(int) ([]byte, error) {
			n, err := get()
			if err != nil {
				return nil, err
			}
			if n == 0 || n > uint64(len(ciphertext)) {
				return nil, errors.New("invalid checkpoint ciphertext length")
			}
			_, err = io.ReadFull(r, ciphertext[:int(n)])
			return ciphertext[:int(n)], err
		}, readField)
	if err != nil {
		return nil, err
	}
	if r.N != 0 {
		return nil, errors.New("trailing state checkpoint data")
	}
	return s, nil
}
