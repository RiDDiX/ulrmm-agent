// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"os"
	"slices"
	"sort"

	"git.riddix.de/RiDDiX/ulrmm-agent/internal/disklayout"
)

type fetchBlock func(int64, string, int) ([]byte, error)
type snapshot struct {
	fetch  fetchBlock
	size   int64
	index  int64
	cached []byte
}

func (s *snapshot) ReadAt(buf []byte, pos int64) (int, error) {
	if pos < 0 || pos > s.size-int64(len(buf)) {
		return 0, io.ErrUnexpectedEOF
	}
	done := 0
	for done < len(buf) {
		idx := pos / blockSize
		if len(s.cached) == 0 || s.index != idx {
			data, e := s.fetch(idx, "", int(min(blockSize, s.size-idx*blockSize)))
			if e != nil {
				return done, e
			}
			s.index, s.cached = idx, data
		}
		n := copy(buf[done:], s.cached[pos%blockSize:])
		done += n
		pos += int64(n)
	}
	return done, nil
}

var errGeometry = errors.New("incompatible disk layout or sector size")
var le = binary.LittleEndian

type table struct {
	kind            string
	regions         []disklayout.Region
	header, entries []byte
}

func readTable(r io.ReaderAt, size, sector int64) (table, error) {
	meta := map[string]any{}
	regions, e := disklayout.Read(r, size, sector, meta)
	var t table
	if e != nil {
		return t, e
	}
	t.kind = meta["table"].(string)
	t.regions = regions
	sort.Slice(regions, func(i, j int) bool { return regions[i].Offset < regions[j].Offset })
	last := sector
	for _, p := range regions {
		if p.Offset < last {
			return t, errGeometry
		}
		last = p.Offset + p.Size
	}
	if t.kind != "gpt" {
		return t, nil
	}
	t.header = meta["gpt_header"].([]byte)
	t.entries = meta["gpt_entries"].([]byte)
	final := uint64(size/sector - 1)
	backup := make([]byte, sector)
	if _, e = r.ReadAt(backup, size-sector); e != nil {
		return t, e
	}
	n := le.Uint32(backup[12:])
	crc := le.Uint32(backup[16:])
	clear(backup[16:20])
	lba := le.Uint64(backup[72:])
	if n < 92 || int64(n) > sector || !bytes.Equal(backup[:16], t.header[:16]) || crc32.ChecksumIEEE(backup[:n]) != crc ||
		le.Uint64(t.header[32:]) != final || le.Uint64(backup[24:]) != final || le.Uint64(backup[32:]) != 1 ||
		!bytes.Equal(backup[40:72], t.header[40:72]) || !bytes.Equal(backup[80:92], t.header[80:92]) ||
		lba <= le.Uint64(backup[48:]) || lba >= final || int64(final-lba)*sector < int64(len(t.entries)) {
		return t, errGeometry
	}
	copyTable := make([]byte, len(t.entries))
	if _, e = r.ReadAt(copyTable, int64(lba)*sector); e != nil {
		return t, e
	}
	if !bytes.Equal(t.entries, copyTable) {
		return t, errGeometry
	}
	return t, nil
}

func (t table) relocate(f *os.File, m manifest, size int64) error {
	// Full restore to a larger disk. Keep partition extents unchanged.
	sector := m.Sector
	last := uint64(size/sector - 1)
	lba := last - uint64((int64(len(t.entries))+sector-1)/sector)
	primary := bytes.Clone(t.header)
	le.PutUint64(primary[32:], last)
	le.PutUint64(primary[48:], lba-1)
	backup := bytes.Clone(primary)
	le.PutUint64(backup[24:], last)
	le.PutUint64(backup[32:], 1)
	le.PutUint64(backup[72:], lba)
	for _, h := range [][]byte{primary, backup} {
		clear(h[16:20])
		le.PutUint32(h[16:], crc32.ChecksumIEEE(h[:le.Uint32(h[12:])]))
	}
	mbr := make([]byte, sector)
	if _, e := f.ReadAt(mbr, 0); e != nil {
		return e
	}
	for i := 446; i < 510; i += 16 {
		if mbr[i+4] == 0xee {
			le.PutUint32(mbr[i+12:], uint32(min(last, 0xffffffff)))
		}
	}
	if _, e := f.WriteAt(make([]byte, sector), m.Size-sector); e != nil {
		return e
	}
	padded := make([]byte, int64(last-lba)*sector)
	copy(padded, t.entries)
	if _, e := f.WriteAt(padded, int64(lba)*sector); e != nil {
		return e
	}
	if _, e := f.WriteAt(backup, size-sector); e != nil {
		return e
	}
	if _, e := f.WriteAt(primary, sector); e != nil {
		return e
	}
	_, e := f.WriteAt(mbr, 0)
	return e
}

func restoreDisk(f *os.File, size, sector int64, m manifest, fetch fetchBlock, st *stats) error {
	if sector != m.Sector || (sector != 512 && sector != 4096) || size < m.Size || size%sector != 0 || m.Size%sector != 0 || m.Size < 2*sector || len(m.Partitions) == 0 {
		return errGeometry
	}
	delta := m.Settings.Delta
	disk := m.Partitions[0].Offset != 0
	compatible := size == m.Size
	var layout table
	if disk {
		reader := &snapshot{fetch: fetch, size: m.Size}
		var e error
		layout, e = readTable(reader, m.Size, sector)
		if e != nil {
			return e
		}
		if len(layout.regions) != len(m.Partitions) {
			return errGeometry
		}
		for _, p := range m.Partitions {
			if !slices.ContainsFunc(layout.regions, func(r disklayout.Region) bool { return p.Offset == r.Offset && p.Size == r.Size }) {
				return errGeometry
			}
		}
		if delta {
			old, err := readTable(f, size, sector)
			compatible = compatible && err == nil && layout.kind == old.kind && slices.Equal(layout.regions, old.regions)
		}
	} else if delta {
		head := make([]byte, min(m.Size, 4096))
		if _, e := f.ReadAt(head, 0); e != nil {
			return e
		}
		compatible = compatible && !bytes.Equal(head, make([]byte, len(head)))
	}
	if !compatible {
		if !m.Settings.FullFallback {
			return errors.New("new or different target requires explicit full-write fallback")
		}
		delta = false
	}
	buf := make([]byte, blockSize)
	count := 1 + (m.Size-1)/blockSize
	// Publish the partition table only after all subsequent blocks succeeded.
	for i := count - 1; i >= 0; i-- {
		off := i * blockSize
		n := int(min(blockSize, m.Size-off))
		hash := ""
		if delta {
			if _, e := f.ReadAt(buf[:n], off); e != nil {
				return e
			}
			hash = checksum(buf[:n])
			st.Compared++
		}
		data, e := fetch(i, hash, n)
		if e != nil {
			return e
		}
		if data == nil && delta {
			st.Skipped++
			st.Saved += int64(n)
			continue
		}
		if len(data) != n {
			return io.ErrUnexpectedEOF
		}
		if _, e = f.WriteAt(data, off); e != nil {
			return e
		}
		st.Written++
	}
	if size > m.Size && layout.kind == "gpt" {
		if e := layout.relocate(f, m, size); e != nil {
			return e
		}
	}
	if e := f.Sync(); e != nil {
		return e
	}
	if disk {
		actual, e := readTable(f, size, sector)
		if e != nil || actual.kind != layout.kind || !slices.Equal(actual.regions, layout.regions) {
			return errGeometry
		}
	}
	return nil
}
