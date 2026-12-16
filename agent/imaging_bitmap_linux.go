// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type freeRange struct{ start, end int64 }
type freeRanges []freeRange

func (ranges freeRanges) Free(at, n int64) bool {
	i := sort.Search(len(ranges), func(i int) bool { return ranges[i].end > at })
	return i < len(ranges) && at >= ranges[i].start && at+n <= ranges[i].end
}
func (ranges freeRanges) checked(base, size int64) (freeRanges, error) {
	sort.Slice(ranges, func(i, j int) bool { return ranges[i].start < ranges[j].start })
	out := ranges[:0]
	for _, r := range ranges {
		if r.start < 0 || r.end <= r.start || r.end > size {
			return nil, errors.New("invalid free space extent")
		}
		r.start += base
		r.end += base
		if n := len(out); n != 0 {
			if r.start < out[n-1].end {
				return nil, errors.New("overlapping free extents")
			}
			if r.start == out[n-1].end {
				out[n-1].end = r.end
				continue
			}
		}
		out = append(out, r)
	}
	return out, nil
}
func number(s string) int64 {
	n, e := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if e != nil {
		return -1
	}
	return n
}
func extFree(s string, size int64) (freeRanges, error) {
	var block, total, free, seen int64
	var regions freeRanges
	clean := false
	bad := errors.New("ext filesystem not clean or incomplete block bitmap")
	for _, line := range strings.Split(s, "\n") {
		name, arg, _ := strings.Cut(line, ":")
		switch name {
		case "Filesystem state":
			clean = strings.TrimSpace(arg) == "clean"
		case "Filesystem features":
			if strings.Contains(arg, "bigalloc") || strings.Contains(arg, "needs_recovery") {
				return nil, bad
			}
		case "Block size":
			block = number(arg)
		case "Block count":
			total = number(arg)
		case "Free blocks":
			free = number(arg)
		case "  Free blocks":
			if block < 1024 || block > 65536 || total <= 0 || total > size/block {
				return nil, bad
			}
			if strings.TrimSpace(arg) == "" {
				continue
			}
			for _, piece := range strings.Split(arg, ",") {
				a, b, pair := strings.Cut(piece, "-")
				start := number(a)
				end := start
				if pair {
					end = number(b)
				}
				if start < 1 || end < start || end >= total {
					return nil, bad
				}
				seen += end - start + 1
				regions = append(regions, freeRange{start * block, (end + 1) * block})
			}
		}
	}
	if !clean || seen != free || total == 0 || block == 0 {
		return nil, bad
	}
	return regions, nil
}
func xfsFree(s string, size int64) (freeRanges, error) {
	var block, agblocks int64
	var ranges freeRanges
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) != 3 {
			continue
		}
		switch f[0] {
		case "blocksize":
			block = number(f[2])
		case "agblocks":
			agblocks = number(f[2])
		case "agno":
			continue
		default:
			ag, first, n := number(f[0]), number(f[1]), number(f[2])
			if block < 512 || block > 65536 || agblocks < 1 || agblocks > size/block || ag < 0 || ag > size/block/agblocks || first < 1 || n < 1 || n > agblocks-first {
				return nil, errors.New("invalid XFS allocation group")
			}
			start := (ag*agblocks + first) * block
			ranges = append(ranges, freeRange{start, start + n*block})
		}
	}
	if len(ranges) == 0 {
		return nil, errors.New("XFS free space not reported")
	}
	return ranges, nil
}

var dataStripe = regexp.MustCompile(`(?m)CHUNK_ITEM ([0-9]+)\)[^\n]*\n\s*length ([0-9]+) [^\n]*type DATA\|single\s+io_align [^\n]*\n\s*num_stripes 1 [^\n]*\n\s*stripe 0 devid [0-9]+ offset ([0-9]+)`)
var spaceExtent = regexp.MustCompile(`\(([0-9]+) FREE_SPACE_EXTENT ([0-9]+)\)`)

func btrfsFree(chunks, spaces string, size int64) (freeRanges, error) {
	if strings.Count(chunks, " DEV_ITEM ") != 1 {
		return nil, errors.New("Btrfs requires a single device for sparse imaging")
	}
	var ranges freeRanges
	// Logical free extents are not device offsets. Only translate extents
	// entirely within a known single DATA stripe, never DUP or metadata.
	extents := spaceExtent.FindAllStringSubmatch(spaces, -1)
	for _, m := range dataStripe.FindAllStringSubmatch(chunks, -1) {
		start, length, at := number(m[1]), number(m[2]), number(m[3])
		if start < 0 || length <= 0 || at < 0 || at > size-length {
			continue
		}
		for _, f := range extents {
			off, n := number(f[1])-start, number(f[2])
			if off < 0 || n <= 0 || off > length-n {
				continue
			}
			p := at + off
			// Never skip the fixed superblock mirrors.
			mirror := false
			for _, sb := range []int64{64 << 10, 64 << 20, 256 << 30} {
				if p <= sb && sb < p+n {
					mirror = true
				}
			}
			if !mirror {
				ranges = append(ranges, freeRange{p, p + n})
			}
		}
	}
	if len(ranges) == 0 {
		return nil, errors.New("no verifiable single-stripe Btrfs free ranges")
	}
	return ranges, nil
}
func linuxBitmap(ctx context.Context, device, fs string, base, size int64) (freeRanges, error) {
	var s string
	var err error
	var ranges freeRanges
	switch fs {
	case "ext2", "ext3", "ext4":
		s, err = captureCommand(ctx, "dumpe2fs", device)
		if err == nil {
			ranges, err = extFree(s, size)
		}
	case "xfs":
		s, err = captureCommand(ctx, "xfs_db", "-r", "-c", "sb 0", "-c", "p blocksize agblocks", "-c", "freesp -d", device)
		if err == nil {
			ranges, err = xfsFree(s, size)
		}
	case "btrfs":
		s, err = captureCommand(ctx, "btrfs", "inspect-internal", "dump-tree", "-t", "chunk", device)
		if err == nil {
			var spaces string
			spaces, err = captureCommand(ctx, "btrfs", "inspect-internal", "dump-tree", "-t", "free-space", device)
			if err == nil {
				ranges, err = btrfsFree(s, spaces, size)
			}
		}
	default:
		return nil, fmt.Errorf("no allocation map for %q", fs)
	}
	if err != nil {
		return nil, err
	}
	return ranges.checked(base, size)
}
