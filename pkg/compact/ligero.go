package compact

import (
	"bytes"
	"encoding/binary"
	"errors"

	"github.com/UQOne/UMIQO/pkg/core"
)

const (
	responseFields = 4096 + 2*8192 - 3424
	queries        = 672
	rows           = 31
	salt           = 32
	digest         = 48
	base           = digest + responseFields*32 + queries*(salt+rows*32)
	ProofSavings   = responseFields/4 + queries*(rows/4)
)

var errProof = errors.New("invalid compact Unified proof layout")

func proofStart(raw []byte, savings int) (int, error) {
	const off = len(core.UnifiedProofMagic)
	if len(raw) < off+2 || len(raw) > core.MaxShieldedProofBytes-savings || !bytes.HasPrefix(raw, []byte(core.UnifiedProofMagic)) {
		return 0, errProof
	}
	n := int(binary.BigEndian.Uint16(raw[off:]))
	prefix := off + 2 + n
	tail := len(raw) + savings - prefix - base
	if n == 0 || n > core.MaxLegacyProofBytes || tail < 0 || tail > queries*15*digest || tail%digest != 0 {
		return 0, errProof
	}
	return prefix + digest, nil
}

func PackProof(dst, raw []byte) error {
	start, err := proofStart(raw, 0)
	if err != nil || len(dst) != len(raw)-ProofSavings {
		return errProof
	}
	copy(dst, raw[:start])
	dst, raw = dst[start:], raw[start:]
	for i := 0; i <= queries; i++ {
		count := responseFields
		if i != 0 {
			copy(dst, raw[:salt])
			dst, raw = dst[salt:], raw[salt:]
			count = rows
		}
		for ; count >= 4; count -= 4 {
			a, b, c, d := raw[0], raw[32], raw[64], raw[96]
			if (a|b|c|d)&0xc0 != 0 {
				return errProof
			}
			copy(dst, raw[:96])
			dst[0], dst[32], dst[64] = a|(d>>4)<<6, b|(d>>2)<<6, c|d<<6
			copy(dst[96:], raw[97:128])
			dst, raw = dst[127:], raw[128:]
		}
		copy(dst, raw[:count*32])
		dst, raw = dst[count*32:], raw[count*32:]
	}
	copy(dst, raw)
	return nil
}

func UnpackProof(raw []byte) ([]byte, error) {
	start, err := proofStart(raw, ProofSavings)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(raw)+ProofSavings)
	copy(out, raw[:start])
	dst, raw := out[start:], raw[start:]
	for i := 0; i <= queries; i++ {
		count := responseFields
		if i != 0 {
			copy(dst, raw[:salt])
			dst, raw = dst[salt:], raw[salt:]
			count = rows
		}
		for ; count >= 4; count -= 4 {
			a, b, c := raw[0], raw[32], raw[64]
			copy(dst, raw[:96])
			dst[0], dst[32], dst[64] = a&63, b&63, c&63
			dst[96] = (a>>6)<<4 | (b>>6)<<2 | (c >> 6)
			copy(dst[97:], raw[96:127])
			dst, raw = dst[128:], raw[127:]
		}
		copy(dst, raw[:count*32])
		dst, raw = dst[count*32:], raw[count*32:]
	}
	copy(dst, raw)
	return out, nil
}
