// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"context"
	"encoding/binary"
	"errors"
	"math/bits"
)

// Buffered volume-filter ABI, kept in sync with drivers/windows/ulrmmcbt.h.
// The kernel map is advisory. Phase 3 still hashes all allocated VSS blocks.
const (
	cbtQuery uint32 = 0x80016000
	cbtRead  uint32 = 0x80016004
	cbtPage         = 4096
)

type cbtIO func(context.Context, uint32, []byte, []byte) (int, error)
type kernelChanges struct {
	call   cbtIO
	volume string
	size   int64
}

var _ CBTProvider = kernelChanges{}

func (c kernelChanges) query(ctx context.Context) (uint64, uint32, error) {
	var header [24]byte
	n, e := c.call(ctx, cbtQuery, nil, header[:])
	u := binary.LittleEndian
	gen, count := u.Uint64(header[8:]), u.Uint32(header[16:])
	if e != nil || n != len(header) || u.Uint32(header[:]) != 1 || u.Uint32(header[4:]) != 20 || gen == 0 || count == 0 || count > 1<<24 || u.Uint32(header[20:]) != 0 {
		return 0, 0, errors.New("invalid or discontinuous kernel CBT map")
	}
	return gen, count, nil
}
func (c kernelChanges) Changes(ctx context.Context, v *captureView) (string, error) {
	gen, count, e := c.query(ctx)
	if e != nil {
		return "", e
	}
	if c.size <= 0 || uint64((c.size-1)>>20)+1 > uint64(count) {
		return "", errors.New("volume exceeds kernel CBT capacity")
	}
	var input [16]byte
	var page [cbtPage]byte
	u := binary.LittleEndian
	u.PutUint64(input[:], gen)
	total, changed := int((count+7)/8), 0
	for pos := 0; pos < total; {
		length := min(cbtPage, total-pos)
		u.PutUint32(input[8:], uint32(pos))
		u.PutUint32(input[12:], uint32(length))
		n, err := c.call(ctx, cbtRead, input[:], page[:length])
		if err != nil || n != length {
			return "", errors.New("incomplete kernel CBT response")
		}
		for _, b := range page[:n] {
			changed += bits.OnesCount8(b)
		}
		pos += n
	}
	if last, n, err := c.query(ctx); err != nil || last != gen || n != count {
		return "", errors.New("kernel CBT generation changed")
	}
	v.layout["kernel_cbt:"+c.volume] = map[string]any{"generation": gen, "dirty_blocks": changed, "block_size": 1 << 20, "capacity": count}
	return v.metrics.Mode, nil
}
