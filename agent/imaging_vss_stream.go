// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"archive/tar"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
)

const (
	vssLayoutFormat    = 1
	vssFileCheckFormat = 1
	vssHeadSize        = 1 << 20
	vssLayoutMax       = 1 << 20
	vssFileCheckMax    = 1 << 20
	vssReportMax       = 256 << 10
	vssReportMembers   = 1040
	vssDisksMax        = 8
	vssPartitionsMax   = 128
	vssRawDoubleMax    = 1 << 30
	vssRawAttempts     = 3
)

// imagingSealV2 is the seal digest of a sparse point: the stream length, the
// number of stored blocks and each stored block's index and SHA-256.
type imagingSealV2 struct {
	entries []byte
	parts   int
}

func (s *imagingSealV2) add(index int, id [32]byte) {
	s.entries = binary.BigEndian.AppendUint64(s.entries, uint64(index))
	s.entries = append(s.entries, id[:]...)
	s.parts++
}

func (s *imagingSealV2) sum(rawSize int64) string {
	h := sha256.New()
	h.Write([]byte("ulrmm-seal-2\n"))
	h.Write(binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, uint64(rawSize)), uint64(s.parts)))
	h.Write(s.entries)
	return hex.EncodeToString(h.Sum(nil))
}

// vssGUID formats a GUID in its on-disk byte order, lowercase without braces.
func vssGUID(b []byte) string {
	le := binary.LittleEndian
	return fmt.Sprintf("%08x-%04x-%04x-%x-%x", le.Uint32(b), le.Uint16(b[4:]), le.Uint16(b[6:]), b[8:10], b[10:16])
}

type vssGPT struct {
	DiskGUID                string
	Entries, EntrySize      int64
	FirstUsable, LastUsable int64
	Parts                   []vssGPTEntry
}

type vssGPTEntry struct {
	Number      int
	Type, ID    string
	First, Last int64
	Attributes  uint64
	Name        string
}

// backupSectors is the size of the backup GPT at the end of the disk in sectors.
func (g vssGPT) backupSectors(sector int64) int64 {
	return 1 + (g.Entries*g.EntrySize+sector-1)/sector
}

// vssParseGPT reads the primary GPT from the first MiB of a disk and checks
// both CRCs, so the layout always matches the head member.
func vssParseGPT(head []byte, sector int64) (vssGPT, error) {
	le := binary.LittleEndian
	bad := func(what string) (vssGPT, error) {
		return vssGPT{}, errors.New("The primary partition table " + what + ".")
	}
	if sector != 512 && sector != 4096 || int64(len(head)) < 2*sector {
		return bad("is missing")
	}
	h := head[sector : 2*sector]
	size := int64(le.Uint32(h[12:]))
	if string(h[:8]) != "EFI PART" || size < 92 || size > sector || le.Uint64(h[24:]) != 1 {
		return bad("has no valid header")
	}
	header := bytes.Clone(h[:size])
	clear(header[16:20])
	if crc32.ChecksumIEEE(header) != le.Uint32(h[16:]) {
		return bad("has a wrong header checksum")
	}
	g := vssGPT{DiskGUID: vssGUID(h[56:72]), FirstUsable: int64(le.Uint64(h[40:])), LastUsable: int64(le.Uint64(h[48:])),
		Entries: int64(le.Uint32(h[80:])), EntrySize: int64(le.Uint32(h[84:]))}
	at := int64(le.Uint64(h[72:]))
	if g.EntrySize < 128 || g.EntrySize > 4096 || g.EntrySize%8 != 0 || g.Entries < 1 || g.Entries > 4096 || at < 2 ||
		at*sector+g.Entries*g.EntrySize > int64(len(head)) || g.FirstUsable > g.LastUsable {
		return bad("lies outside the first MiB of the disk")
	}
	array := head[at*sector : at*sector+g.Entries*g.EntrySize]
	if crc32.ChecksumIEEE(array) != le.Uint32(h[88:]) {
		return bad("has a wrong entry checksum")
	}
	for i := range g.Entries {
		e := array[i*g.EntrySize : (i+1)*g.EntrySize]
		if bytes.Equal(e[:16], make([]byte, 16)) {
			continue
		}
		p := vssGPTEntry{Number: int(i) + 1, Type: vssGUID(e[:16]), ID: vssGUID(e[16:32]),
			First: int64(le.Uint64(e[32:])), Last: int64(le.Uint64(e[40:])), Attributes: le.Uint64(e[48:])}
		if p.First < g.FirstUsable || p.Last > g.LastUsable || p.First > p.Last {
			return bad(fmt.Sprintf("has partition %d outside the usable area", p.Number))
		}
		name := make([]uint16, 0, 36)
		for k := 56; k+1 < 128 && len(name) < 36; k += 2 {
			c := le.Uint16(e[k:])
			if c == 0 {
				break
			}
			name = append(name, c)
		}
		p.Name = string(utf16.Decode(name))
		g.Parts = append(g.Parts, p)
	}
	slices.SortFunc(g.Parts, func(a, b vssGPTEntry) int { return cmp.Compare(a.First, b.First) })
	for i := 1; i < len(g.Parts); i++ {
		if g.Parts[i].First <= g.Parts[i-1].Last {
			return bad("has overlapping partitions")
		}
	}
	return g, nil
}

type vssLayout struct {
	Format   int             `json:"format"`
	Method   string          `json:"method"`
	Firmware string          `json:"firmware"`
	Windows  vssLayoutOS     `json:"windows"`
	Disks    []vssLayoutDisk `json:"disks"`
}

type vssLayoutOS struct {
	Build       uint32 `json:"build"`
	ProductType byte   `json:"product_type"`
}

type vssLayoutDisk struct {
	Key        string          `json:"key"`
	System     bool            `json:"system"`
	Style      string          `json:"style"`
	GUID       string          `json:"guid"`
	Size       int64           `json:"size"`
	SectorSize int64           `json:"sector_size"`
	GPT        vssLayoutGPT    `json:"gpt"`
	Partitions []vssLayoutPart `json:"partitions"`
}

type vssLayoutGPT struct {
	Entries     int64 `json:"entries"`
	EntrySize   int64 `json:"entry_size"`
	FirstUsable int64 `json:"first_usable"`
	LastUsable  int64 `json:"last_usable"`
}

type vssLayoutPart struct {
	Number     int     `json:"number"`
	Type       string  `json:"type"`
	ID         string  `json:"id"`
	Offset     int64   `json:"offset"`
	Length     int64   `json:"length"`
	Attributes uint64  `json:"attributes"`
	Name       string  `json:"name"`
	Role       string  `json:"role"`
	Volume     string  `json:"volume"`
	Mount      string  `json:"mount"`
	FS         string  `json:"fs"`
	BitLocker  string  `json:"bitlocker"`
	Member     *string `json:"member"`
	Read       string  `json:"read"`
}

// vssPlanDisk is one captured disk: its head and backup GPT bytes and the
// partitions in disk order.
type vssPlanDisk struct {
	Disk   vssDisk
	System bool
	GPT    vssGPT
	Head   []byte
	Backup []byte
	Parts  []vssPlanPart
}

type vssPlanPart struct {
	Layout vssLayoutPart
}

// vssPlan maps the partitions of the captured disks to members: the system
// disk whole (MSR excepted), other disks only with their included volumes.
// joined tells which system volumes are in the snapshot set.
func vssPlan(h vssHost, disks []vssPlanDisk, include []string, joined func(string) bool) error {
	changed := errors.New("The backup source changed.")
	if len(disks) > vssDisksMax {
		return fmt.Errorf("The selected volumes lie on more than %d disks.", vssDisksMax)
	}
	matched := map[string]bool{}
	for i := range disks {
		d := &disks[i]
		if d.GPT.DiskGUID != d.Disk.ID {
			return changed
		}
		if len(d.GPT.Parts) > vssPartitionsMax {
			return fmt.Errorf("Disk %s has more than %d partitions.", d.Disk.ID, vssPartitionsMax)
		}
		d.Parts = nil
		for _, e := range d.GPT.Parts {
			p := vssLayoutPart{Number: e.Number, Type: e.Type, ID: e.ID, Offset: e.First * d.Disk.SectorSize,
				Length: (e.Last - e.First + 1) * d.Disk.SectorSize, Attributes: e.Attributes, Name: e.Name, BitLocker: "off", Read: "none"}
			var v *vssVolume
			for k := range h.Volumes {
				x := &h.Volumes[k]
				if len(x.Extents) == 1 && x.Extents[0].Disk == d.Disk.Number && x.Extents[0].Offset == p.Offset {
					v = x
				}
			}
			if v != nil {
				if v.Extents[0].Length != p.Length {
					return changed
				}
				p.Volume, p.Mount, p.FS = v.ID, v.Mount, v.FS
			}
			p.Role = vssRole(e.Type, v != nil && v.ID == h.SystemVolume)
			switch {
			case e.Type == gptMSRType:
			case d.System && v == nil:
				p.Read = "raw"
			case d.System && joined(v.ID):
				p.Read = "shadow"
			case d.System:
				if p.Length > vssRawDoubleMax {
					return fmt.Errorf("Partition %d on disk %s cannot join the snapshot and is larger than 1 GiB.", p.Number, d.Disk.ID)
				}
				p.Read = "raw-double"
			case v != nil && slices.Contains(include, v.ID):
				p.Read = "shadow"
			}
			if p.Read != "none" {
				name := fmt.Sprintf("p/%s/%d.raw", d.Disk.ID, p.Number)
				p.Member = &name
				if v != nil {
					matched[v.ID] = true
				}
			}
			d.Parts = append(d.Parts, vssPlanPart{Layout: p})
		}
	}
	for _, id := range include {
		if !matched[id] {
			return changed
		}
	}
	return nil
}

func vssRole(typ string, windows bool) string {
	switch {
	case typ == gptESPType:
		return "esp"
	case typ == gptMSRType:
		return "msr"
	case windows:
		return "windows"
	case typ == gptRecoveryType:
		return "recovery"
	case typ == gptBasicType:
		return "data"
	}
	return "other"
}

func vssLayoutJSON(h vssHost, disks []vssPlanDisk) ([]byte, error) {
	l := vssLayout{Format: vssLayoutFormat, Method: windowsVSSMethod, Firmware: "uefi", Windows: vssLayoutOS{h.Build, h.ProductType}, Disks: []vssLayoutDisk{}}
	for _, d := range disks {
		ld := vssLayoutDisk{Key: d.Disk.ID, System: d.System, Style: "gpt", GUID: d.GPT.DiskGUID, Size: d.Disk.Size, SectorSize: d.Disk.SectorSize,
			GPT:        vssLayoutGPT{d.GPT.Entries, d.GPT.EntrySize, d.GPT.FirstUsable, d.GPT.LastUsable},
			Partitions: []vssLayoutPart{}}
		for _, p := range d.Parts {
			ld.Partitions = append(ld.Partitions, p.Layout)
		}
		l.Disks = append(l.Disks, ld)
	}
	data, err := json.Marshal(l)
	if err == nil && len(data) > vssLayoutMax {
		err = errors.New("The disk layout is larger than 1 MiB.")
	}
	return data, err
}

type vssWriter struct {
	Name    string `json:"name"`
	State   string `json:"state"`
	Failure string `json:"failure"`
}

type vssReport struct {
	Format   int               `json:"format"`
	Writers  []vssWriter       `json:"writers"`
	Volumes  []*vssVolumeStats `json:"volumes"`
	Retries  []vssRetry        `json:"retries"`
	Checks   vssChecks         `json:"checks"`
	Members  []vssMemberAt     `json:"members"`
	Warnings []string          `json:"warnings"`
	Timings  vssTimings        `json:"timings_ms"`
}

type vssVolumeStats struct {
	Member    string      `json:"member"`
	Mount     string      `json:"mount"`
	Read      string      `json:"read"`
	Bitmap    bool        `json:"bitmap"`
	ReadBytes int64       `json:"read_bytes"`
	ZeroBytes int64       `json:"zero_bytes"`
	Paging    []vssPaging `json:"paging"`
}

type vssPaging struct {
	File  string `json:"file"`
	Bytes int64  `json:"bytes"`
}

type vssRetry struct {
	Member   string `json:"member"`
	Attempts int    `json:"attempts"`
}

type vssChecks struct {
	MFT struct {
		Records    int64 `json:"records"`
		Runs       int64 `json:"runs"`
		Violations int64 `json:"violations"`
	} `json:"mft"`
	FileCheck struct {
		Eligible int `json:"eligible"`
		Chosen   int `json:"chosen"`
		Skipped  int `json:"skipped"`
	} `json:"file_check"`
}

type vssMemberAt struct {
	Name   string `json:"name"`
	Offset int64  `json:"offset"`
	Size   int64  `json:"size"`
}

type vssTimings struct {
	Metadata int64 `json:"metadata"`
	Snapshot int64 `json:"snapshot"`
	Scan     int64 `json:"scan"`
	Transfer int64 `json:"transfer"`
}

type vssFileCheck struct {
	Format   int              `json:"format"`
	Seed     string           `json:"seed"`
	Count    int              `json:"count"`
	Eligible int              `json:"eligible"`
	Files    []vssCheckedFile `json:"files"`
}

// vssCheckedFile is one seeded file; Runs hold partition offsets (-1 for a
// sparse run), the stream offsets are filled in when the record is written.
type vssCheckedFile struct {
	Member      string     `json:"member"`
	Record      uint64     `json:"record"`
	Path        string     `json:"path"`
	Size        int64      `json:"size"`
	InitSize    int64      `json:"init_size"`
	ClusterSize int64      `json:"cluster_size"`
	Resident    *string    `json:"resident"`
	Runs        [][2]int64 `json:"-"`
	StreamRuns  [][]any    `json:"runs"`
	SHA256      string     `json:"sha256"`
}

// vssMask marks the clusters of an NTFS member whose bytes are kept. The
// bytes after the last cluster, such as the backup boot sector, are always read.
type vssMask struct {
	bits    []byte
	cluster int64
	covered int64
}

func newVSSMask(bitmap []byte, clusters, cluster, length int64) (*vssMask, error) {
	if cluster <= 0 || imagingBlock%cluster != 0 || clusters <= 0 || int64(len(bitmap)) < (clusters+7)/8 || clusters*cluster > length {
		return nil, fmt.Errorf("the volume bitmap of %d clusters of %d bytes does not fit a partition of %d bytes", clusters, cluster, length)
	}
	return &vssMask{bits: bytes.Clone(bitmap[:(clusters+7)/8]), cluster: cluster, covered: clusters * cluster}, nil
}

func (m *vssMask) kept(c int64) bool { return m.bits[c>>3]&(1<<(c&7)) != 0 }

// exclude drops the runs [lcn, clusters] of a file from the kept clusters and
// gives the bytes that were kept; a run without an LCN is skipped.
func (m *vssMask) exclude(runs [][2]int64) int64 {
	var n int64
	for _, r := range runs {
		for c := r[0]; r[0] >= 0 && c < r[0]+r[1] && c*m.cluster < m.covered; c++ {
			if m.kept(c) {
				m.bits[c>>3] &^= 1 << (c & 7)
				n++
			}
		}
	}
	return n * m.cluster
}

// needed reports whether [off, off+n) holds a kept cluster or bytes after the bitmap.
func (m *vssMask) needed(off, n int64) bool {
	if off+n > m.covered {
		return true
	}
	for c := off / m.cluster; c < (off+n)/m.cluster; c++ {
		if m.kept(c) {
			return true
		}
	}
	return false
}

// zero clears the clusters of buf, which holds [off, off+len(buf)), that are
// not kept, and gives the bytes it cleared.
func (m *vssMask) zero(off int64, buf []byte) int64 {
	var n int64
	end := off + int64(len(buf))
	if end > m.covered {
		end = m.covered
	}
	for c := off / m.cluster; c*m.cluster < end; c++ {
		if !m.kept(c) {
			s := c*m.cluster - off
			clear(buf[s : s+m.cluster])
			n += m.cluster
		}
	}
	return n
}

// vssMember is one partition member; open gives its reader when its turn
// comes and the function that releases it.
type vssMember struct {
	name   string
	length int64
	open   func() (io.ReaderAt, func(), error)
	mask   *vssMask
	stats  *vssVolumeStats
}

type vssStreamDisk struct {
	key          string
	head, backup []byte
	parts        []*vssMember
}

type vssTrailer struct {
	Layout    vssLocation `json:"layout"`
	FileCheck vssLocation `json:"filecheck"`
	Report    vssLocation `json:"report"`
}

type vssLocation struct {
	Offset int64 `json:"offset"`
	Size   int64 `json:"size"`
}

type vssStreamWriter struct {
	archive *tar.Writer
	written *tarCounter
	members []vssMemberAt
}

func (w *vssStreamWriter) header(name string, size int64) (int64, error) {
	h := &tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o600, Size: size, ModTime: time.Unix(0, 0), Format: tar.FormatPAX}
	if err := writeAlignedHeader(w.archive, w.written, h); err != nil {
		return 0, err
	}
	w.members = append(w.members, vssMemberAt{name, w.written.n, size})
	return w.written.n, nil
}

func (w *vssStreamWriter) blob(name string, data []byte) (vssLocation, error) {
	at, err := w.header(name, int64(len(data)))
	if err == nil {
		_, err = w.archive.Write(data)
	}
	return vssLocation{at, int64(len(data))}, err
}

// partition writes one member in pieces of the block size: a piece whose
// clusters are all free is written as zeros without a read, a read piece
// gets its free clusters cleared.
func (w *vssStreamWriter) partition(ctx context.Context, m *vssMember, buf []byte) error {
	if _, err := w.header(m.name, m.length); err != nil {
		return err
	}
	src, done, err := m.open()
	if err != nil {
		return err
	}
	defer done()
	for off := int64(0); off < m.length; off += imagingBlock {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		n := m.length - off
		if n > imagingBlock {
			n = imagingBlock
		}
		piece := buf[:n]
		if m.mask != nil && !m.mask.needed(off, n) {
			piece = imagingZero[:n]
			m.stats.ZeroBytes += n
		} else {
			if _, err := src.ReadAt(piece, off); err != nil {
				return err
			}
			m.stats.ReadBytes += n
			if m.mask != nil {
				m.stats.ZeroBytes += m.mask.zero(off, piece)
			}
		}
		if _, err := w.archive.Write(piece); err != nil {
			return err
		}
	}
	return nil
}

// vssSince times the transfer; the stream vector test fixes it.
var vssSince = time.Since

// vssWriteStream writes the windows-vss-volumes-v1 stream: layout, the disks
// with their heads, backup GPTs and partitions, the file check record and
// the report, which lists every other member.
func vssWriteStream(ctx context.Context, out io.Writer, layout []byte, disks []vssStreamDisk, check vssFileCheck, report *vssReport, buf []byte) (vssTrailer, error) {
	start := time.Now()
	w := &vssStreamWriter{written: &tarCounter{w: out}}
	w.archive = tar.NewWriter(w.written)
	var t vssTrailer
	var err error
	if t.Layout, err = w.blob(".ulrmm/layout.json", layout); err != nil {
		return t, err
	}
	for _, d := range disks {
		if _, err = w.blob("d/"+d.key+"/head.raw", d.head); err != nil {
			return t, err
		}
		if _, err = w.blob("d/"+d.key+"/gpt-backup.raw", d.backup); err != nil {
			return t, err
		}
		for _, m := range d.parts {
			if err = w.partition(ctx, m, buf); err != nil {
				return t, err
			}
		}
	}
	at := map[string]int64{}
	for _, m := range w.members {
		at[m.Name] = m.Offset
	}
	for i := range check.Files {
		f := &check.Files[i]
		f.StreamRuns = [][]any{}
		for _, r := range f.Runs {
			var off any
			if r[0] >= 0 {
				off = at[f.Member] + r[0]
			}
			f.StreamRuns = append(f.StreamRuns, []any{off, r[1]})
		}
	}
	data, err := json.Marshal(check)
	if err == nil && len(data) > vssFileCheckMax {
		err = errors.New("The file check record is larger than 1 MiB.")
	}
	if err != nil {
		return t, err
	}
	if t.FileCheck, err = w.blob(".ulrmm/filecheck.json", data); err != nil {
		return t, err
	}
	report.Members = w.members
	report.Timings.Transfer = vssSince(start).Milliseconds()
	data, err = json.Marshal(report)
	if err == nil && (len(data) > vssReportMax || len(report.Members) > vssReportMembers) {
		err = errors.New("The backup report is larger than its limit.")
	}
	if err != nil {
		return t, err
	}
	if t.Report, err = w.blob(".ulrmm/report.json", data); err != nil {
		return t, err
	}
	return t, w.archive.Close()
}

// vssParseDisk reads a disk from the answers of IOCTL_DISK_GET_DRIVE_GEOMETRY_EX
// (BytesPerSector at 20, DiskSize at 24) and IOCTL_DISK_GET_DRIVE_LAYOUT_EX
// (style, count, MBR signature or GPT disk GUID at 8, then 144-byte entries
// from 48 with offset 8, length 16 and the GPT type at 32).
func vssParseDisk(n uint32, geometry, layout []byte) (vssDisk, error) {
	d := vssDisk{Number: n}
	le := binary.LittleEndian
	if len(geometry) < 32 {
		return d, fmt.Errorf("geometry of disk %d: %d bytes", n, len(geometry))
	}
	if len(layout) < 48 {
		return d, fmt.Errorf("layout of disk %d: %d bytes", n, len(layout))
	}
	d.SectorSize, d.Size = int64(le.Uint32(geometry[20:])), int64(le.Uint64(geometry[24:]))
	switch le.Uint32(layout) {
	case 0:
		d.Style, d.ID = "mbr", fmt.Sprintf("mbr-%08x", le.Uint32(layout[8:]))
	case 1:
		d.Style, d.ID = "gpt", vssGUID(layout[8:24])
	default:
		d.Style = "raw"
	}
	for i := 0; i < int(le.Uint32(layout[4:])) && 48+144*i+144 <= len(layout); i++ {
		p := layout[48+144*i:]
		if length := int64(le.Uint64(p[16:])); length > 0 {
			part := vssPart{Offset: int64(le.Uint64(p[8:])), Length: length}
			if d.Style == "gpt" {
				part.Type = vssGUID(p[32:48])
			}
			d.Parts = append(d.Parts, part)
		}
	}
	return d, nil
}

// vssParseExtents reads VOLUME_DISK_EXTENTS: the count, then 24-byte extents
// from 8 with the disk number, offset 8 and length 16.
func vssParseExtents(b []byte) []vssExtent {
	le := binary.LittleEndian
	var out []vssExtent
	for i := 0; len(b) >= 8 && i < int(le.Uint32(b)) && 8+24*i+24 <= len(b); i++ {
		o := 8 + 24*i
		out = append(out, vssExtent{Disk: le.Uint32(b[o:]), Offset: int64(le.Uint64(b[o+8:])), Length: int64(le.Uint64(b[o+16:]))})
	}
	return out
}

// vssFirstDrive is the first drive letter root of the null-separated names of
// GetVolumePathNamesForVolumeNameW, as "C:".
func vssFirstDrive(names []uint16) string {
	for i, start := 0, 0; i < len(names); i++ {
		if names[i] != 0 {
			continue
		}
		if s := string(utf16.Decode(names[start:i])); len(s) == 3 && s[1] == ':' && s[2] == '\\' {
			return strings.ToUpper(s[:2])
		}
		start = i + 1
	}
	return ""
}

// vssRunsOf collects a file's runs [lcn, clusters] from the answers of
// FSCTL_GET_RETRIEVAL_POINTERS (count, StartingVcn at 8, then NextVcn and Lcn
// pairs from 16). query answers from a VCN and tells whether more follow; an
// empty answer is a file without clusters.
func vssRunsOf(query func(vcn int64) ([]byte, bool, error)) ([][2]int64, error) {
	le := binary.LittleEndian
	var runs [][2]int64
	for vcn := int64(0); ; {
		out, more, err := query(vcn)
		if err != nil || len(out) == 0 {
			return runs, err
		}
		if len(out) < 16 {
			return nil, errors.New("short retrieval pointers answer")
		}
		count, prev := int(le.Uint32(out)), int64(le.Uint64(out[8:]))
		for i := 0; i < count && 32+16*i <= len(out); i++ {
			next, lcn := int64(le.Uint64(out[16+16*i:])), int64(le.Uint64(out[24+16*i:]))
			runs = append(runs, [2]int64{lcn, next - prev})
			prev = next
		}
		if !more || count == 0 {
			return runs, nil
		}
		if prev <= vcn {
			return nil, errors.New("retrieval pointers do not move forward")
		}
		vcn = prev
	}
}

// vssBitmapOf assembles a volume bitmap and its length in clusters from the
// answers of FSCTL_GET_VOLUME_BITMAP (StartingLcn, BitmapSize from there,
// then the bits from 16). query answers from a cluster and tells whether more follow.
func vssBitmapOf(query func(start int64) ([]byte, bool, error)) ([]byte, int64, error) {
	le := binary.LittleEndian
	var all []byte
	total, start := int64(-1), int64(0)
	for {
		out, more, err := query(start)
		if err != nil {
			return nil, 0, err
		}
		if len(out) < 16 || int64(le.Uint64(out)) != start {
			return nil, 0, errors.New("short or misplaced bitmap answer")
		}
		if total < 0 {
			total = start + int64(le.Uint64(out[8:]))
		}
		all = append(all, out[16:]...)
		if !more {
			break
		}
		if len(out) == 16 {
			return nil, 0, errors.New("bitmap answer with more data but no bits")
		}
		start += int64(len(out)-16) * 8
	}
	if int64(len(all)) < (total+7)/8 {
		return nil, 0, errors.New("the bitmap is shorter than the volume")
	}
	return all[:(total+7)/8], total, nil
}

// vssReadError maps a read error of a member: a lost snapshot is never
// retried, 38 means the tail was read without extended DASD I/O.
func vssReadError(name string, shadow bool, at int64, err error) error {
	var code syscall.Errno
	if errors.As(err, &code) {
		switch {
		case shadow && vssLost(uint32(code)):
			return errors.New(vssLostText(name))
		case uint32(code) == vssErrorHandleEOF:
			return fmt.Errorf("Reading %s at %d hit the end of its file system: extended volume reads are off.", name, at)
		}
		return fmt.Errorf("Reading %s at %d failed: %v (Win32 %d).", name, at, err, uint32(code))
	}
	return fmt.Errorf("Reading %s at %d failed: %v.", name, at, err)
}

// vssRawDouble reads a partition that is not in the snapshot set twice from
// the disk and keeps the data only when both passes hash equal; alloc gives
// the buffer that holds it.
func vssRawDouble(disk io.ReaderAt, length int64, name string, scratch []byte, alloc func(int64) ([]byte, func(), error)) ([]byte, int, func(), error) {
	if length > vssRawDoubleMax {
		return nil, 0, nil, fmt.Errorf("%s cannot join the snapshot and is larger than 1 GiB.", name)
	}
	buf, free, err := alloc(length)
	if err != nil {
		return nil, 0, nil, err
	}
	pass := func(into bool) ([32]byte, error) {
		h := sha256.New()
		for off := int64(0); off < length; off += imagingBlock {
			n := length - off
			if n > imagingBlock {
				n = imagingBlock
			}
			p := scratch[:n]
			if into {
				p = buf[off : off+n]
			}
			if _, err := disk.ReadAt(p, off); err != nil {
				return [32]byte{}, err
			}
			h.Write(p)
		}
		return [32]byte(h.Sum(nil)), nil
	}
	for attempt := 1; attempt <= vssRawAttempts; attempt++ {
		first, err := pass(true)
		if err != nil {
			free()
			return nil, attempt, nil, err
		}
		second, err := pass(false)
		if err != nil {
			free()
			return nil, attempt, nil, err
		}
		if first == second {
			return buf, attempt, free, nil
		}
	}
	free()
	return nil, vssRawAttempts, nil, fmt.Errorf("%s changed during the read; retried %d times.", name, vssRawAttempts)
}
