//go:build !windows

package node

func admissionProcessCPU() (float64, bool) { return 0, false }
