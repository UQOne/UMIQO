package adminauth

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
)

func CheckAddress(admin string) error {
	p, e := netip.ParseAddrPort(admin)
	if e != nil || !p.Addr().Unmap().IsLoopback() || p.Addr().Zone() != "" {
		return errors.New("admin RPC requires a loopback IP:port")
	}
	return nil
}

func LoadOrCreate(dir string) ([32]byte, error) {
	var token [32]byte
	path := filepath.Join(dir, "admin.token")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err == nil {
		if _, err = rand.Read(token[:]); err == nil {
			_, err = io.WriteString(f, hex.EncodeToString(token[:])+"\n")
		}
		if err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err != nil {
			return [32]byte{}, err
		}
		return token, closeErr
	}
	if !errors.Is(err, os.ErrExist) {
		return token, err
	}

	return Read(dir)
}

func Read(dir string) ([32]byte, error) {
	var token [32]byte
	path := filepath.Join(dir, "admin.token")
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return token, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return token, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || stat.Nlink != 1 || stat.Uid != uint32(os.Geteuid()) {
		return token, errors.New("admin.token must be a private regular file owned by the node user")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 66))
	if err != nil {
		return token, err
	}
	defer clear(raw)
	if len(raw) == 65 && raw[64] == '\n' {
		raw = raw[:64]
	}
	if len(raw) != 64 {
		return token, errors.New("invalid admin.token length")
	}
	if _, err = hex.Decode(token[:], raw); err != nil || token == [32]byte{} {
		return [32]byte{}, errors.New("invalid admin.token")
	}
	return token, nil
}
