//go:build !windows || !amd64

package edverify

import "errors"

func openDevice() (device, error) {
	return nil, errors.New("OpenCL Ed25519 acceleration is unavailable on this platform")
}
