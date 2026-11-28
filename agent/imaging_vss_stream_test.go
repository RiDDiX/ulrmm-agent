// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"archive/tar"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf16"
)

const (
	testSysDisk   = "4c1b0e2a-5d3f-4a6b-9c8d-0e1f2a3b4c5d"
	testExtraDisk = "9a8b7c6d-5e4f-4321-8765-0fedcba98765"
	testSector    = 512
	mib           = int64(1 << 20)
)

// testGUIDBytes is the on-disk form of a GUID string.
func testGUIDBytes(s string) []byte {
	h, _ := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	le := binary.LittleEndian
	b := make([]byte, 16)
	le.PutUint32(b, binary.BigEndian.Uint32(h))
	le.PutUint16(b[4:], binary.BigEndian.Uint16(h[4:]))
	le.PutUint16(b[6:], binary.BigEndian.Uint16(h[6:]))
	copy(b[8:], h[8:])
	return b
}

type testPart struct {
	typ, id      string
	offset, size int64
	attributes   uint64
	name         string
}

// testHead is the first MiB of a GPT disk of size bytes with valid CRCs.
func testHead(disk string, size int64, parts []testPart) []byte {
	return testHeadSized(disk, size, testSector, 128, parts)
}

// testHeadSized lays out a protective MBR, the GPT header at LBA 1 and an
// array of entries of 128 bytes at LBA 2, as Windows writes them.
func testHeadSized(disk string, size, sector, entries int64, parts []testPart) []byte {
	le := binary.LittleEndian
	head := make([]byte, mib)
	head[450] = 0xEE
	le.PutUint32(head[454:], 1)
	le.PutUint32(head[458:], uint32(min64(size/sector-1, 0xFFFFFFFF)))
	head[510], head[511] = 0x55, 0xAA
	sectors := (entries*128 + sector - 1) / sector
	array := head[2*sector : 2*sector+entries*128]
	for i, p := range parts {
		e := array[i*128:]
		copy(e, testGUIDBytes(p.typ))
		copy(e[16:], testGUIDBytes(p.id))
		le.PutUint64(e[32:], uint64(p.offset/sector))
		le.PutUint64(e[40:], uint64((p.offset+p.size)/sector-1))
		le.PutUint64(e[48:], p.attributes)
		for k, c := range utf16.Encode([]rune(p.name)) {
			le.PutUint16(e[56+2*k:], c)
		}
	}
	h := head[sector : 2*sector]
	copy(h, "EFI PART")
	le.PutUint32(h[8:], 0x00010000)
	le.PutUint32(h[12:], 92)
	le.PutUint64(h[24:], 1)
	le.PutUint64(h[32:], uint64(size/sector-1))
	le.PutUint64(h[40:], uint64(2+sectors))
	le.PutUint64(h[48:], uint64(size/sector-2-sectors))
	copy(h[56:], testGUIDBytes(disk))
	le.PutUint64(h[72:], 2)
	le.PutUint32(h[80:], uint32(entries))
	le.PutUint32(h[84:], 128)
	le.PutUint32(h[88:], crc32.ChecksumIEEE(array))
	le.PutUint32(h[16:], crc32.ChecksumIEEE(h[:92]))
	return head
}

// testBackup is the backup GPT of a head: the entry array, then the header
// at the last LBA.
func testBackup(head []byte, sector, size int64) []byte {
	le := binary.LittleEndian
	h := bytes.Clone(head[sector : sector+92])
	array := int64(le.Uint32(h[80:])) * int64(le.Uint32(h[84:]))
	e := (array + sector - 1) / sector
	out := make([]byte, (1+e)*sector)
	copy(out, head[2*sector:2*sector+array])
	last := size/sector - 1
	le.PutUint64(h[24:], uint64(last))
	le.PutUint64(h[32:], 1)
	le.PutUint64(h[72:], uint64(last-e))
	clear(h[16:20])
	le.PutUint32(h[16:], crc32.ChecksumIEEE(h))
	copy(out[e*sector:], h)
	return out
}

// testSource is a partition whose byte i is i*7+seed; it records its reads.
type testSource struct {
	seed  byte
	size  int64
	reads []int64
}

func (s *testSource) ReadAt(p []byte, off int64) (int, error) {
	s.reads = append(s.reads, off)
	for i := range p {
		p[i] = byte(int64(i)+off)*7 + s.seed
	}
	return len(p), nil
}

func testPartition(seed byte, size int64) []byte {
	b := make([]byte, size)
	(&testSource{seed: seed}).ReadAt(b, 0)
	return b
}

// testSysParts and testExtraParts lay out a system disk with ESP, MSR,
// Windows, an OEM partition without a volume and a recovery partition, and
// a second disk with one selected and one other volume.
var testSysParts = []testPart{
	{gptESPType, "0f0e0d0c-0b0a-0908-0706-050403020100", 1 * mib, 3 * mib, 0x8000000000000001, "EFI system partition"},
	{gptMSRType, "1f0e0d0c-0b0a-0908-0706-050403020100", 4 * mib, 1 * mib, 0, "Microsoft reserved partition"},
	{gptBasicType, "2f0e0d0c-0b0a-0908-0706-050403020100", 5 * mib, 40*mib + 4096, 0, "Basic data partition"},
	{"de94bba4-06d1-4d40-a16a-bfd50179d6ab", "3f0e0d0c-0b0a-0908-0706-050403020100", 46 * mib, 2*mib + 512, 0, "OEM"},
	{gptRecoveryType, "4f0e0d0c-0b0a-0908-0706-050403020100", 49 * mib, 6 * mib, 0x8000000000000001, ""},
}

var testExtraParts = []testPart{
	{gptBasicType, "5f0e0d0c-0b0a-0908-0706-050403020100", 1 * mib, 4 * mib, 0, "Data"},
	{gptBasicType, "6f0e0d0c-0b0a-0908-0706-050403020100", 6 * mib, 2 * mib, 0, "Other"},
}

// testHost is a healthy Windows 11 source with the disks above.
func testHost() vssHost {
	h := vssHost{Arch: "amd64", Build: 26200, ProductType: 1, UEFI: true, DeviceUUID: "4C4C4544-0034-3510-8052-B4C04F4D4E32", Requester: true,
		SystemVolume: `\\?\Volume{c}\`, BitLockerProvider: true,
		Disks: []vssDisk{
			{Number: 0, Style: "gpt", ID: testSysDisk, Size: 64 * mib, SectorSize: testSector, Entries: 128, EntrySize: 128},
			{Number: 1, Style: "gpt", ID: testExtraDisk, Size: 16 * mib, SectorSize: testSector, Entries: 128, EntrySize: 128},
		},
		Volumes: []vssVolume{
			{ID: `\\?\Volume{esp}\`, FS: "FAT32", Extents: []vssExtent{{0, 1 * mib, 3 * mib}}},
			{ID: `\\?\Volume{c}\`, Mount: "C:", FS: "NTFS", Fixed: true, Extents: []vssExtent{{0, 5 * mib, 40*mib + 4096}}, Used: 20 * mib},
			{ID: `\\?\Volume{re}\`, FS: "NTFS", Extents: []vssExtent{{0, 49 * mib, 6 * mib}}},
			{ID: `\\?\Volume{d}\`, Mount: "D:", FS: "NTFS", Fixed: true, Extents: []vssExtent{{1, 1 * mib, 4 * mib}}},
			{ID: `\\?\Volume{e}\`, Mount: "E:", FS: "NTFS", Fixed: true, Extents: []vssExtent{{1, 6 * mib, 2 * mib}}},
		}}
	for _, p := range testSysParts {
		h.Disks[0].Parts = append(h.Disks[0].Parts, vssPart{p.typ, p.offset, p.size})
	}
	for _, p := range testExtraParts {
		h.Disks[1].Parts = append(h.Disks[1].Parts, vssPart{p.typ, p.offset, p.size})
	}
	return h
}

// testFixture is the host with its disks planned: the recovery volume did
// not join the set, D: is selected.
func testFixture(t *testing.T) (vssHost, []vssPlanDisk) {
	t.Helper()
	h := testHost()
	var disks []vssPlanDisk
	for i, parts := range [][]testPart{testSysParts, testExtraParts} {
		d := h.Disks[i]
		head := testHead(d.ID, d.Size, parts)
		g, err := vssParseGPT(head, testSector)
		if err != nil {
			t.Fatal(err)
		}
		disks = append(disks, vssPlanDisk{Disk: d, System: i == 0, GPT: g, Head: head, Backup: bytes.Repeat([]byte{byte(i + 1)}, int(g.backupSectors(testSector)*testSector))})
	}
	include := []string{`\\?\Volume{esp}\`, `\\?\Volume{c}\`, `\\?\Volume{re}\`, `\\?\Volume{d}\`}
	if err := vssPlan(h, disks, include, func(id string) bool { return id != `\\?\Volume{re}\` }); err != nil {
		t.Fatal(err)
	}
	return h, disks
}

// testStream writes the fixture's stream with sources that follow the
// partition seeds; mask applies to the Windows volume.
func testStream(t *testing.T, h vssHost, disks []vssPlanDisk, mask *vssMask, check vssFileCheck) ([]byte, vssTrailer, map[string]*testSource) {
	t.Helper()
	sources := map[string]*testSource{}
	var stream []vssStreamDisk
	report := &vssReport{Format: 1, Writers: []vssWriter{}, Volumes: []*vssVolumeStats{}, Retries: []vssRetry{}, Warnings: []string{}}
	for _, d := range disks {
		sd := vssStreamDisk{key: d.Disk.ID, head: d.Head, backup: d.Backup}
		for _, p := range d.Parts {
			if p.Layout.Member == nil {
				continue
			}
			src := &testSource{seed: byte(p.Layout.Number), size: p.Layout.Length}
			sources[*p.Layout.Member] = src
			stats := &vssVolumeStats{Member: *p.Layout.Member, Mount: p.Layout.Mount, Read: p.Layout.Read, Paging: []vssPaging{}}
			report.Volumes = append(report.Volumes, stats)
			m := &vssMember{name: *p.Layout.Member, length: p.Layout.Length, stats: stats,
				open: func() (io.ReaderAt, func(), error) { return src, func() {}, nil }}
			if p.Layout.Role == "windows" {
				m.mask = mask
			}
			sd.parts = append(sd.parts, m)
		}
		stream = append(stream, sd)
	}
	layout, err := vssLayoutJSON(h, disks)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	trailer, err := vssWriteStream(context.Background(), &out, layout, stream, check, report, make([]byte, imagingBlock))
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes(), trailer, sources
}

type testMember struct {
	name   string
	offset int64
	data   []byte
}

type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// testMembers reads the stream back with its data offsets.
func testMembers(t *testing.T, stream []byte) []testMember {
	t.Helper()
	c := &countReader{r: bytes.NewReader(stream)}
	tr := tar.NewReader(c)
	var out []testMember
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		// the grid padding, which extractors skip
		if h.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		at := c.n
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, testMember{h.Name, at, data})
	}
}

func TestVSSMemberOrderAndGrid(t *testing.T) {
	h, disks := testFixture(t)
	stream, _, _ := testStream(t, h, disks, nil, vssFileCheck{Format: 1, Files: []vssCheckedFile{}})
	var names []string
	for _, m := range testMembers(t, stream) {
		names = append(names, m.name)
		if int64(len(m.data)) >= imagingBlock && m.offset%imagingBlock != 0 {
			t.Errorf("%s starts at %d, off the block grid", m.name, m.offset)
		}
	}
	want := []string{".ulrmm/layout.json",
		"d/" + testSysDisk + "/head.raw", "d/" + testSysDisk + "/gpt-backup.raw",
		"p/" + testSysDisk + "/1.raw", "p/" + testSysDisk + "/3.raw", "p/" + testSysDisk + "/4.raw", "p/" + testSysDisk + "/5.raw",
		"d/" + testExtraDisk + "/head.raw", "d/" + testExtraDisk + "/gpt-backup.raw", "p/" + testExtraDisk + "/1.raw",
		".ulrmm/filecheck.json", ".ulrmm/report.json"}
	if !slices.Equal(names, want) {
		t.Fatalf("members\n%q\nwant\n%q", names, want)
	}
}

func TestVSSMemberLengthEqualsPartition(t *testing.T) {
	h, disks := testFixture(t)
	reads := map[string]string{}
	for _, d := range disks {
		for _, p := range d.Parts {
			reads[fmt.Sprintf("%s/%d", d.Disk.ID[:4], p.Layout.Number)] = p.Layout.Read
			if (p.Layout.Member == nil) != (p.Layout.Read == "none") {
				t.Errorf("partition %d: member %v with read %s", p.Layout.Number, p.Layout.Member, p.Layout.Read)
			}
		}
	}
	if fmt.Sprint(reads) != "map[4c1b/1:shadow 4c1b/2:none 4c1b/3:shadow 4c1b/4:raw 4c1b/5:raw-double 9a8b/1:shadow 9a8b/2:none]" {
		t.Fatalf("read kinds %v", reads)
	}
	stream, _, _ := testStream(t, h, disks, nil, vssFileCheck{Format: 1, Files: []vssCheckedFile{}})
	got := map[string][]byte{}
	for _, m := range testMembers(t, stream) {
		got[m.name] = m.data
	}
	for _, d := range disks {
		for _, p := range d.Parts {
			if p.Layout.Member == nil {
				continue
			}
			if data := got[*p.Layout.Member]; !bytes.Equal(data, testPartition(byte(p.Layout.Number), p.Layout.Length)) {
				t.Errorf("%s: %d bytes, partition has %d", *p.Layout.Member, len(data), p.Layout.Length)
			}
		}
		if !bytes.Equal(got["d/"+d.Disk.ID+"/head.raw"], d.Head) || len(got["d/"+d.Disk.ID+"/gpt-backup.raw"]) != 33*testSector {
			t.Errorf("disk %s: head or backup GPT differ", d.Disk.ID)
		}
	}
	// a raw-double read is refused above 1 GiB, a size change refuses the plan
	big := slices.Clone(disks)
	big[0].GPT.Parts = slices.Clone(big[0].GPT.Parts)
	big[0].GPT.Parts[4].Last = big[0].GPT.Parts[4].First + (vssRawDoubleMax+mib)/testSector - 1
	h.Volumes[2].Extents[0].Length = vssRawDoubleMax + mib
	err := vssPlan(h, big, []string{`\\?\Volume{c}\`}, func(id string) bool { return id != `\\?\Volume{re}\` })
	if err == nil || err.Error() != "Partition 5 on disk "+testSysDisk+" cannot join the snapshot and is larger than 1 GiB." {
		t.Fatalf("raw double read above 1 GiB: %v", err)
	}
	h.Volumes[2].Extents[0].Length = 6*mib - 512
	if err := vssPlan(h, disks, nil, func(string) bool { return true }); err == nil || err.Error() != "The backup source changed." {
		t.Fatalf("volume shorter than its partition: %v", err)
	}
}

// testMask marks clusters of 4 KiB: set lists the used ones.
func testMask(t *testing.T, clusters int64, length int64, set ...int64) *vssMask {
	t.Helper()
	bitmap := make([]byte, (clusters+7)/8)
	for _, c := range set {
		bitmap[c>>3] |= 1 << (c & 7)
	}
	m, err := newVSSMask(bitmap, clusters, 4096, length)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// testWriteMember writes one member alone and returns its data and reads.
func testWriteMember(t *testing.T, m *vssMember, src *testSource) ([]byte, *vssVolumeStats) {
	t.Helper()
	m.stats = &vssVolumeStats{Paging: []vssPaging{}}
	m.open = func() (io.ReaderAt, func(), error) { return src, func() {}, nil }
	var out bytes.Buffer
	_, err := vssWriteStream(context.Background(), &out, []byte("{}"), []vssStreamDisk{{key: "k", parts: []*vssMember{m}}},
		vssFileCheck{Files: []vssCheckedFile{}}, &vssReport{}, make([]byte, imagingBlock))
	if err != nil {
		t.Fatal(err)
	}
	for _, member := range testMembers(t, out.Bytes()) {
		if member.name == m.name {
			return member.data, m.stats
		}
	}
	t.Fatal("member missing")
	return nil, nil
}

func TestPieceZeroingFromBitmap(t *testing.T) {
	const length = 4 * imagingBlock
	// clusters 0 and 2 of the first piece are used, the rest of it is free
	m := testMask(t, length/4096, length, 0, 2, 600, 1023)
	src := &testSource{seed: 3}
	data, stats := testWriteMember(t, &vssMember{name: "p/k/1.raw", length: length, mask: m}, src)
	want := testPartition(3, length)
	for c := int64(0); c < length/4096; c++ {
		if !slices.Contains([]int64{0, 2, 600, 1023}, c) {
			clear(want[c*4096 : (c+1)*4096])
		}
	}
	if !bytes.Equal(data, want) {
		t.Fatal("free clusters were not zeroed or used clusters were changed")
	}
	// pieces 0 and 1 hold used clusters, 2 and 3 none
	if !slices.Equal(src.reads, []int64{0, imagingBlock}) || stats.ReadBytes != 2*imagingBlock || stats.ZeroBytes != length-4*4096 {
		t.Fatalf("reads %v, stats %+v", src.reads, stats)
	}
}

func TestPieceZeroingPagingExtents(t *testing.T) {
	const length = 3 * imagingBlock
	all := make([]int64, length/4096)
	for i := range all {
		all[i] = int64(i)
	}
	m := testMask(t, length/4096, length, all...)
	// a page file over piece 1 entirely and part of piece 2, a virtual run
	if got := m.exclude([][2]int64{{512, 512}, {1024, 10}, {-1, 99}}); got != 522*4096 {
		t.Fatalf("excluded %d bytes", got)
	}
	if again := m.exclude([][2]int64{{512, 4}}); again != 0 {
		t.Fatalf("cleared clusters counted again: %d", again)
	}
	src := &testSource{seed: 9}
	data, stats := testWriteMember(t, &vssMember{name: "p/k/2.raw", length: length, mask: m}, src)
	want := testPartition(9, length)
	clear(want[512*4096 : 1034*4096])
	if !bytes.Equal(data, want) || !slices.Equal(src.reads, []int64{0, 2 * imagingBlock}) || stats.ZeroBytes != 522*4096 {
		t.Fatalf("reads %v, stats %+v", src.reads, stats)
	}
}

func TestAllFreePieceNotRead(t *testing.T) {
	const length = 3 * imagingBlock
	m := testMask(t, length/4096, length, 1100)
	src := &testSource{seed: 1}
	data, stats := testWriteMember(t, &vssMember{name: "p/k/3.raw", length: length, mask: m}, src)
	if !slices.Equal(src.reads, []int64{2 * imagingBlock}) {
		t.Fatalf("read %v; only piece 2 holds a used cluster", src.reads)
	}
	if !bytes.Equal(data[:2*imagingBlock], make([]byte, 2*imagingBlock)) || stats.ZeroBytes != length-4096 {
		t.Fatalf("free pieces are not zeros: %+v", stats)
	}
}

func TestTailBytesAlwaysRead(t *testing.T) {
	// the file system ends 4 KiB plus one sector before the partition: the
	// backup boot sector lies after the last cluster
	const length = 2*imagingBlock + 4096 + 512
	m := testMask(t, 2*imagingBlock/4096, length)
	src := &testSource{seed: 5}
	data, stats := testWriteMember(t, &vssMember{name: "p/k/4.raw", length: length, mask: m}, src)
	if !slices.Equal(src.reads, []int64{2 * imagingBlock}) || stats.ReadBytes != 4096+512 {
		t.Fatalf("reads %v, stats %+v", src.reads, stats)
	}
	if !bytes.Equal(data[2*imagingBlock:], testPartition(5, length)[2*imagingBlock:]) || int64(len(data)) != length {
		t.Fatal("tail bytes after the bitmap were not kept")
	}
	if _, err := newVSSMask(make([]byte, 1), 8, 4096, 4096*7); err == nil {
		t.Fatal("a bitmap larger than its partition was accepted")
	}
}

func TestLayoutJSONSchema(t *testing.T) {
	h, disks := testFixture(t)
	raw, err := vssLayoutJSON(h, disks)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var l map[string]any
	if err := dec.Decode(&l); err != nil {
		t.Fatal(err)
	}
	keys := func(m map[string]any) []string {
		var k []string
		for key := range m {
			k = append(k, key)
		}
		slices.Sort(k)
		return k
	}
	if fmt.Sprint(keys(l)) != "[disks firmware format method windows]" || l["format"] != json.Number("1") || l["method"] != windowsVSSMethod ||
		l["firmware"] != "uefi" || fmt.Sprint(l["windows"]) != "map[build:26200 product_type:1]" {
		t.Fatalf("layout %v", l)
	}
	ds := l["disks"].([]any)
	d := ds[0].(map[string]any)
	if len(ds) != 2 || fmt.Sprint(keys(d)) != "[gpt guid key partitions sector_size size style system]" || d["key"] != testSysDisk ||
		d["guid"] != testSysDisk || d["system"] != true || d["style"] != "gpt" || d["size"] != json.Number(fmt.Sprint(64*mib)) ||
		fmt.Sprint(d["gpt"]) != "map[entries:128 entry_size:128 first_usable:34 last_usable:131038]" || ds[1].(map[string]any)["system"] != false {
		t.Fatalf("disk %v", d)
	}
	parts := d["partitions"].([]any)
	esp, msr, win := parts[0].(map[string]any), parts[1].(map[string]any), parts[2].(map[string]any)
	if fmt.Sprint(keys(esp)) != "[attributes bitlocker fs id length member mount name number offset read role type volume]" ||
		esp["attributes"] != json.Number("9223372036854775809") || esp["type"] != gptESPType || esp["id"] != "0f0e0d0c-0b0a-0908-0706-050403020100" ||
		esp["role"] != "esp" || esp["fs"] != "FAT32" || esp["mount"] != "" || esp["bitlocker"] != "off" || esp["read"] != "shadow" ||
		esp["name"] != "EFI system partition" || esp["offset"] != json.Number(fmt.Sprint(mib)) || esp["member"] != "p/"+testSysDisk+"/1.raw" {
		t.Fatalf("esp %v", esp)
	}
	if msr["member"] != nil || msr["read"] != "none" || msr["role"] != "msr" || msr["volume"] != "" || msr["fs"] != "" {
		t.Fatalf("msr %v", msr)
	}
	if win["role"] != "windows" || win["mount"] != "C:" || win["volume"] != `\\?\Volume{c}\` || parts[3].(map[string]any)["role"] != "other" ||
		parts[4].(map[string]any)["role"] != "recovery" || parts[4].(map[string]any)["read"] != "raw-double" {
		t.Fatalf("partitions %v", parts)
	}
	// a damaged entry array is refused, not laid out
	head := slices.Clone(disks[0].Head)
	head[2*testSector+60] ^= 1
	if _, err := vssParseGPT(head, testSector); err == nil || err.Error() != "The primary partition table has a wrong entry checksum." {
		t.Fatalf("damaged GPT: %v", err)
	}
}

func TestReportMembersMatchOffsets(t *testing.T) {
	h, disks := testFixture(t)
	resident := "aGVsbG8="
	check := vssFileCheck{Format: 1, Seed: strings.Repeat("ab", 16), Count: 32, Eligible: 2, Files: []vssCheckedFile{
		{Member: "p/" + testSysDisk + "/3.raw", Record: 70, Path: `Windows\a.txt`, Size: 6000, InitSize: 6000, ClusterSize: 4096, Runs: [][2]int64{{8192, 4096}, {-1, 4096}}},
		{Member: "p/" + testSysDisk + "/3.raw", Record: 71, Path: "b", Size: 5, InitSize: 5, ClusterSize: 4096, Resident: &resident, Runs: [][2]int64{}},
	}}
	stream, trailer, _ := testStream(t, h, disks, nil, check)
	members := testMembers(t, stream)
	at := map[string]testMember{}
	for _, m := range members {
		at[m.name] = m
	}
	var report vssReport
	if err := json.Unmarshal(at[".ulrmm/report.json"].data, &report); err != nil {
		t.Fatal(err)
	}
	if len(report.Members) != len(members)-1 {
		t.Fatalf("%d report members for %d stream members", len(report.Members), len(members))
	}
	for _, m := range report.Members {
		if got := at[m.Name]; got.offset != m.Offset || int64(len(got.data)) != m.Size || !bytes.Equal(stream[m.Offset:m.Offset+m.Size], got.data) {
			t.Errorf("%s: report %d+%d, stream %d+%d", m.Name, m.Offset, m.Size, got.offset, len(got.data))
		}
	}
	for name, loc := range map[string]vssLocation{".ulrmm/layout.json": trailer.Layout, ".ulrmm/filecheck.json": trailer.FileCheck, ".ulrmm/report.json": trailer.Report} {
		if at[name].offset != loc.Offset || int64(len(at[name].data)) != loc.Size || loc.Size == 0 {
			t.Errorf("trailer %s %+v, stream %d+%d", name, loc, at[name].offset, len(at[name].data))
		}
	}
	var fc map[string]any
	dec := json.NewDecoder(bytes.NewReader(at[".ulrmm/filecheck.json"].data))
	dec.UseNumber()
	if err := dec.Decode(&fc); err != nil {
		t.Fatal(err)
	}
	files := fc["files"].([]any)
	runs := fmt.Sprint(files[0].(map[string]any)["runs"])
	if want := fmt.Sprintf("[[%d 4096] [<nil> 4096]]", at["p/"+testSysDisk+"/3.raw"].offset+8192); runs != want || fmt.Sprint(files[1].(map[string]any)["runs"]) != "[]" ||
		files[1].(map[string]any)["resident"] != resident || files[0].(map[string]any)["resident"] != nil || fc["seed"] != check.Seed {
		t.Fatalf("file check runs %s, want %s: %v", runs, want, fc)
	}
	if len(report.Volumes) != 5 || report.Volumes[3].Read != "raw-double" || report.Timings.Transfer < 0 {
		t.Fatalf("report volumes %+v", report.Volumes)
	}
}

func TestSealV2Vectors(t *testing.T) {
	data, err := os.ReadFile("testdata/imaging_seal_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		RawSize int64   `json:"raw_size"`
		Parts   [][]any `json:"parts"`
		SHA256  string  `json:"sha256"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) < 5 {
		t.Fatalf("%d vectors", len(vectors))
	}
	for i, v := range vectors {
		var s imagingSealV2
		for _, p := range v.Parts {
			id, _ := hex.DecodeString(p[1].(string))
			s.add(int(p[0].(float64)), [32]byte(id))
		}
		if got := s.sum(v.RawSize); got != v.SHA256 || s.parts != len(v.Parts) {
			t.Errorf("vector %d: %s, want %s", i, got, v.SHA256)
		}
	}
	// the prefix and both counts are part of the digest
	var a, b imagingSealV2
	a.add(1, sha256.Sum256([]byte("x")))
	b.add(1, sha256.Sum256([]byte("x")))
	if a.sum(10) == b.sum(11) || a.sum(10) != b.sum(10) {
		t.Fatal("the raw size does not change the digest")
	}
}

func TestGPT4KSectors(t *testing.T) {
	const sector = 4096
	// 130 entries of 128 bytes fill 4 sectors and 256 bytes of a fifth
	parts := []testPart{
		{gptESPType, "0f0e0d0c-0b0a-0908-0706-050403020100", 1 * mib, mib, 0, "EFI system partition"},
		{gptBasicType, "2f0e0d0c-0b0a-0908-0706-050403020100", 2 * mib, 8 * mib, 0, "Basic data partition"},
	}
	size := 16 * mib
	head := testHeadSized(testSysDisk, size, sector, 130, parts)
	g, err := vssParseGPT(head, sector)
	if err != nil {
		t.Fatal(err)
	}
	if g.Entries != 130 || g.FirstUsable != 7 || g.LastUsable != size/sector-7 || g.backupSectors(sector) != 6 || len(g.Parts) != 2 ||
		g.Parts[1].First != 2*mib/sector || g.Parts[1].Last != 10*mib/sector-1 {
		t.Fatalf("GPT %+v, backup %d sectors", g, g.backupSectors(sector))
	}
	h := testHost()
	h.Disks = []vssDisk{{Number: 0, Style: "gpt", ID: testSysDisk, Size: size, SectorSize: sector, Entries: g.Entries, EntrySize: g.EntrySize,
		Parts: []vssPart{{gptESPType, mib, mib}, {gptBasicType, 2 * mib, 8 * mib}}}}
	h.Volumes = []vssVolume{
		{ID: `\\?\Volume{esp}\`, FS: "FAT32", Extents: []vssExtent{{0, mib, mib}}},
		{ID: `\\?\Volume{c}\`, Mount: "C:", FS: "NTFS", Fixed: true, Extents: []vssExtent{{0, 2 * mib, 8 * mib}}},
	}
	disks := []vssPlanDisk{{Disk: h.Disks[0], System: true, GPT: g, Head: head, Backup: testBackup(head, sector, size)}}
	if err := vssPlan(h, disks, []string{`\\?\Volume{esp}\`, `\\?\Volume{c}\`}, func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if l := disks[0].Parts[1].Layout; l.Offset != 2*mib || l.Length != 8*mib || l.Read != "shadow" || len(disks[0].Backup) != 6*sector {
		t.Fatalf("plan %+v", l)
	}
	if c := vssCapability(h); !c.Ready || c.SectorSize != sector || c.MinTargetSize != 10*mib+6*sector {
		t.Fatalf("capability %+v", c)
	}
}

func TestVSSParseDisk(t *testing.T) {
	le := binary.LittleEndian
	// DISK_GEOMETRY_EX: DISK_GEOMETRY (BytesPerSector at 20), DiskSize at 24
	geometry := make([]byte, 40)
	le.PutUint32(geometry[20:], 4096)
	le.PutUint64(geometry[24:], uint64(64*mib))
	// DRIVE_LAYOUT_INFORMATION_EX: style, count, the GPT disk id at 8, entries of
	// PARTITION_INFORMATION_EX (144 bytes) from 48: offset 8, length 16, type 32
	layout := make([]byte, 48+144*4)
	le.PutUint32(layout, 1)
	le.PutUint32(layout[4:], 3)
	copy(layout[8:], testGUIDBytes(testSysDisk))
	entry := func(i int, offset, length int64, typ string) {
		p := layout[48+144*i:]
		le.PutUint64(p[8:], uint64(offset))
		le.PutUint64(p[16:], uint64(length))
		copy(p[32:], testGUIDBytes(typ))
	}
	entry(0, mib, 100*mib, gptESPType)
	entry(2, 101*mib, 8*mib, gptBasicType)
	d, err := vssParseDisk(3, geometry, layout)
	if err != nil || d.Number != 3 || d.Style != "gpt" || d.ID != testSysDisk || d.SectorSize != 4096 || d.Size != 64*mib ||
		fmt.Sprint(d.Parts) != fmt.Sprint([]vssPart{{gptESPType, mib, 100 * mib}, {gptBasicType, 101 * mib, 8 * mib}}) {
		t.Fatalf("GPT disk %+v, %v", d, err)
	}
	// an MBR disk has its signature at 8 and no partition types
	le.PutUint32(layout, 0)
	le.PutUint32(layout[8:], 0x1a2b3c4d)
	if d, _ := vssParseDisk(3, geometry, layout); d.Style != "mbr" || d.ID != "mbr-1a2b3c4d" || len(d.Parts) != 2 || d.Parts[0].Type != "" {
		t.Fatalf("MBR disk %+v", d)
	}
	le.PutUint32(layout, 2)
	if d, _ := vssParseDisk(3, geometry, layout); d.Style != "raw" || d.ID != "" {
		t.Fatalf("raw disk %+v", d)
	}
	// a count beyond the answer stops at its end
	le.PutUint32(layout, 1)
	le.PutUint32(layout[4:], 9)
	if d, _ := vssParseDisk(3, geometry, layout[:48+144*2]); len(d.Parts) != 1 {
		t.Fatalf("count beyond the answer: %+v", d.Parts)
	}
	if _, err := vssParseDisk(3, geometry[:31], layout); err == nil {
		t.Fatal("short geometry accepted")
	}
	if _, err := vssParseDisk(3, geometry, layout[:47]); err == nil {
		t.Fatal("short layout accepted")
	}
}

func TestVSSParseExtents(t *testing.T) {
	le := binary.LittleEndian
	// VOLUME_DISK_EXTENTS: count, padding, DISK_EXTENT (number, padding, offset, length)
	b := make([]byte, 8+24*2)
	le.PutUint32(b, 2)
	for i, e := range []vssExtent{{1, mib, 4 * mib}, {2, 0, 3 * mib}} {
		le.PutUint32(b[8+24*i:], e.Disk)
		le.PutUint64(b[16+24*i:], uint64(e.Offset))
		le.PutUint64(b[24+24*i:], uint64(e.Length))
	}
	if got := vssParseExtents(b); fmt.Sprint(got) != fmt.Sprint([]vssExtent{{1, mib, 4 * mib}, {2, 0, 3 * mib}}) {
		t.Fatalf("extents %v", got)
	}
	le.PutUint32(b, 3)
	if got := vssParseExtents(b); len(got) != 2 {
		t.Fatalf("count beyond the answer: %v", got)
	}
	if vssParseExtents(b[:7]) != nil || vssParseExtents(nil) != nil {
		t.Fatal("short answer gave extents")
	}
}

func TestVSSFirstDrive(t *testing.T) {
	multi := func(names ...string) []uint16 {
		var out []uint16
		for _, n := range names {
			out = append(append(out, utf16.Encode([]rune(n))...), 0)
		}
		return append(out, 0)
	}
	for want, names := range map[string][]uint16{
		"D:": multi(`C:\Mount\data\`, `d:\`, `E:\`),
		"C:": multi(`C:\`),
		"":   multi(`C:\Mount\data\`),
	} {
		if got := vssFirstDrive(names); got != want {
			t.Errorf("%q: got %q", want, got)
		}
	}
	if vssFirstDrive(nil) != "" || vssFirstDrive([]uint16{0}) != "" {
		t.Fatal("empty names gave a drive")
	}
}

func TestVSSRunsOf(t *testing.T) {
	le := binary.LittleEndian
	// RETRIEVAL_POINTERS_BUFFER: count, padding, StartingVcn, then NextVcn and Lcn pairs
	answer := func(start int64, extents ...[2]int64) []byte {
		b := make([]byte, 16+16*len(extents))
		le.PutUint32(b, uint32(len(extents)))
		le.PutUint64(b[8:], uint64(start))
		for i, e := range extents {
			le.PutUint64(b[16+16*i:], uint64(e[0]))
			le.PutUint64(b[24+16*i:], uint64(e[1]))
		}
		return b
	}
	var asked []int64
	answers := map[int64][]byte{0: answer(0, [2]int64{10, 100}, [2]int64{15, -1}), 15: answer(15, [2]int64{20, 300})}
	runs, err := vssRunsOf(func(vcn int64) ([]byte, bool, error) {
		asked = append(asked, vcn)
		return answers[vcn], vcn == 0, nil
	})
	if err != nil || fmt.Sprint(runs) != "[[100 10] [-1 5] [300 5]]" || fmt.Sprint(asked) != "[0 15]" {
		t.Fatalf("runs %v, asked %v, %v", runs, asked, err)
	}
	// a file without clusters answers with nothing
	if runs, err := vssRunsOf(func(int64) ([]byte, bool, error) { return nil, false, nil }); runs != nil || err != nil {
		t.Fatalf("resident file: %v %v", runs, err)
	}
	boom := errors.New("boom")
	if _, err := vssRunsOf(func(int64) ([]byte, bool, error) { return nil, false, boom }); err != boom {
		t.Fatalf("error: %v", err)
	}
	if _, err := vssRunsOf(func(int64) ([]byte, bool, error) { return make([]byte, 8), false, nil }); err == nil {
		t.Fatal("short answer accepted")
	}
	// a count beyond the answer stops at its end
	short := answer(0, [2]int64{10, 100}, [2]int64{15, 200})[:32]
	if runs, _ := vssRunsOf(func(int64) ([]byte, bool, error) { return short, false, nil }); fmt.Sprint(runs) != "[[100 10]]" {
		t.Fatalf("count beyond the answer: %v", runs)
	}
	stuck := answer(15, [2]int64{15, 100})
	if _, err := vssRunsOf(func(int64) ([]byte, bool, error) { return stuck, true, nil }); err == nil {
		t.Fatal("an answer that does not move forward accepted")
	}
}

func TestVSSBitmapOf(t *testing.T) {
	le := binary.LittleEndian
	// VOLUME_BITMAP_BUFFER: StartingLcn, BitmapSize from there, then the bits
	answer := func(start, clusters int64, bits ...byte) []byte {
		b := le.AppendUint64(le.AppendUint64(nil, uint64(start)), uint64(clusters))
		return append(b, bits...)
	}
	var asked []int64
	bitmap, total, err := vssBitmapOf(func(start int64) ([]byte, bool, error) {
		asked = append(asked, start)
		if start == 0 {
			return answer(0, 20, 0xff, 0x01), true, nil
		}
		return answer(16, 4, 0x0f, 0xee), false, nil
	})
	if err != nil || total != 20 || !bytes.Equal(bitmap, []byte{0xff, 0x01, 0x0f}) || fmt.Sprint(asked) != "[0 16]" {
		t.Fatalf("bitmap %x of %d clusters, asked %v, %v", bitmap, total, asked, err)
	}
	for name, a := range map[string][]byte{"misplaced": answer(8, 20, 0xff, 0xff, 0xff), "short": answer(0, 20, 0xff)[:15], "too few bits": answer(0, 20, 0xff), "more without bits": answer(0, 20)} {
		if _, _, err := vssBitmapOf(func(int64) ([]byte, bool, error) { return a, name == "more without bits", nil }); err == nil {
			t.Errorf("%s answer accepted", name)
		}
	}
}

func TestVSSReadError(t *testing.T) {
	lost := "The snapshot of C: was lost; the shadow storage is too small. Raise its limit."
	for _, c := range []struct {
		shadow bool
		err    error
		want   string
	}{
		{true, syscall.Errno(433), lost},
		{true, syscall.Errno(21), lost},
		{true, fmt.Errorf("wrapped: %w", syscall.Errno(55)), lost},
		{false, syscall.Errno(433), fmt.Sprintf("Reading C: at 4096 failed: %v (Win32 433).", syscall.Errno(433))},
		{true, syscall.Errno(38), "Reading C: at 4096 hit the end of its file system: extended volume reads are off."},
		{true, syscall.Errno(5), fmt.Sprintf("Reading C: at 4096 failed: %v (Win32 5).", syscall.Errno(5))},
		{true, errors.New("boom"), "Reading C: at 4096 failed: boom."},
	} {
		if got := vssReadError("C:", c.shadow, 4096, c.err); got.Error() != c.want {
			t.Errorf("%v: %q", c.err, got)
		}
	}
}

// testFlaky reads data, but each byte differs in the passes before stable.
type testFlaky struct {
	data         []byte
	pass, stable int
	fail         error
}

func (f *testFlaky) ReadAt(p []byte, off int64) (int, error) {
	if off == 0 {
		f.pass++
	}
	if f.fail != nil && f.pass == 2 {
		return 0, f.fail
	}
	copy(p, f.data[off:])
	if f.pass < f.stable {
		for i := range p {
			p[i] ^= byte(f.pass)
		}
	}
	return len(p), nil
}

func TestVSSRawDouble(t *testing.T) {
	length := int64(3*mib + 512)
	data := testPartition(4, length)
	allocs, frees := 0, 0
	alloc := func(n int64) ([]byte, func(), error) { allocs++; return make([]byte, n), func() { frees++ }, nil }
	scratch := make([]byte, imagingBlock)
	name := "Partition 5 on disk " + testSysDisk
	for _, c := range []struct {
		stable, attempts int
		fail             error
		err              string
	}{
		{0, 1, nil, ""},
		// the first attempt's two passes differ, the second's agree
		{3, 2, nil, ""},
		{99, 3, nil, name + " changed during the read; retried 3 times."},
		{0, 1, errors.New("Reading disk failed."), "Reading disk failed."},
	} {
		allocs, frees = 0, 0
		got, attempts, free, err := vssRawDouble(&testFlaky{data: data, stable: c.stable, fail: c.fail}, length, name, scratch, alloc)
		if attempts != c.attempts || fmt.Sprint(err) != cmp.Or(c.err, "<nil>") || allocs != 1 {
			t.Errorf("stable %d: %d attempts, %v", c.stable, attempts, err)
			continue
		}
		if err == nil {
			if !bytes.Equal(got, data) || frees != 0 {
				t.Errorf("stable %d: data differs or was freed", c.stable)
			}
			free()
		}
		if frees != 1 {
			t.Errorf("stable %d: freed %d times", c.stable, frees)
		}
	}
	allocs = 0
	if _, _, _, err := vssRawDouble(&testFlaky{}, vssRawDoubleMax+1, name, scratch, alloc); err == nil || allocs != 0 ||
		err.Error() != name+" cannot join the snapshot and is larger than 1 GiB." {
		t.Fatalf("above 1 GiB: %v, %d allocations", err, allocs)
	}
}

const testVectorSeed = "00112233445566778899aabbccddeeff"

// testVectorData is a member of n bytes with a boot sector signature.
func testVectorData(n int64, seed byte, at int, magic string) []byte {
	b := testPartition(seed, n)
	clear(b[:512])
	copy(b, "\xebR\x90")
	copy(b[at:], magic)
	b[510], b[511] = 0x55, 0xAA
	return b
}

// TestVSSStreamVector writes the stream that agent, server and recovery
// helper all check: a system disk with ESP, MSR, Windows (with a zero block
// and a short tail) and recovery, and a second disk with D: selected and E: not.
func TestVSSStreamVector(t *testing.T) {
	old := vssSince
	vssSince = func(time.Time) time.Duration { return 0 }
	t.Cleanup(func() { vssSince = old })
	sysParts := []testPart{
		{gptESPType, "0f0e0d0c-0b0a-0908-0706-050403020100", 1 * mib, 1 * mib, 0x8000000000000001, "EFI system partition"},
		{gptMSRType, "1f0e0d0c-0b0a-0908-0706-050403020100", 2 * mib, 1 * mib, 0, "Microsoft reserved partition"},
		{gptBasicType, "2f0e0d0c-0b0a-0908-0706-050403020100", 3 * mib, 5 * mib, 0, "Basic data partition"},
		{gptRecoveryType, "4f0e0d0c-0b0a-0908-0706-050403020100", 8 * mib, 1 * mib, 0x8000000000000001, ""},
	}
	extraParts := []testPart{
		{gptBasicType, "5f0e0d0c-0b0a-0908-0706-050403020100", 1 * mib, 2 * mib, 0, "Data"},
		{gptBasicType, "6f0e0d0c-0b0a-0908-0706-050403020100", 3 * mib, 1 * mib, 0, "Other"},
	}
	h := testHost()
	h.Disks = []vssDisk{
		{Number: 0, Style: "gpt", ID: testSysDisk, Size: 64 * mib, SectorSize: testSector, Entries: 128, EntrySize: 128},
		{Number: 1, Style: "gpt", ID: testExtraDisk, Size: 32 * mib, SectorSize: testSector, Entries: 128, EntrySize: 128},
	}
	h.Volumes = []vssVolume{
		{ID: `\\?\Volume{esp}\`, FS: "FAT32", Extents: []vssExtent{{0, 1 * mib, 1 * mib}}},
		{ID: `\\?\Volume{c}\`, Mount: "C:", FS: "NTFS", Fixed: true, Extents: []vssExtent{{0, 3 * mib, 5 * mib}}},
		{ID: `\\?\Volume{re}\`, FS: "NTFS", Extents: []vssExtent{{0, 8 * mib, 1 * mib}}},
		{ID: `\\?\Volume{d}\`, Mount: "D:", FS: "NTFS", Fixed: true, Extents: []vssExtent{{1, 1 * mib, 2 * mib}}},
		{ID: `\\?\Volume{e}\`, Mount: "E:", FS: "NTFS", Fixed: true, Extents: []vssExtent{{1, 3 * mib, 1 * mib}}},
	}
	windows := testVectorData(5*mib, 3, 3, "NTFS    ")
	clear(windows[2*mib : 4*mib])
	data := map[int][]byte{1: testVectorData(mib, 1, 82, "FAT32   "), 3: windows, 4: testVectorData(mib, 4, 3, "NTFS    ")}
	extra := map[int][]byte{1: testVectorData(2*mib, 9, 3, "NTFS    ")}
	var disks []vssPlanDisk
	for i, parts := range [][]testPart{sysParts, extraParts} {
		d := h.Disks[i]
		head := testHead(d.ID, d.Size, parts)
		g, err := vssParseGPT(head, testSector)
		if err != nil {
			t.Fatal(err)
		}
		disks = append(disks, vssPlanDisk{Disk: d, System: i == 0, GPT: g, Head: head, Backup: testBackup(head, testSector, d.Size)})
	}
	include := []string{`\\?\Volume{esp}\`, `\\?\Volume{c}\`, `\\?\Volume{re}\`, `\\?\Volume{d}\`}
	if err := vssPlan(h, disks, include, func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	report := &vssReport{Format: 1, Writers: []vssWriter{{"System Writer", "STABLE", ""}}, Volumes: []*vssVolumeStats{}, Retries: []vssRetry{}, Warnings: []string{}}
	var stream []vssStreamDisk
	for i, d := range disks {
		sd := vssStreamDisk{key: d.Disk.ID, head: d.Head, backup: d.Backup}
		for _, p := range d.Parts {
			if p.Layout.Member == nil {
				continue
			}
			src := bytes.NewReader([]map[int][]byte{data, extra}[i][p.Layout.Number])
			stats := &vssVolumeStats{Member: *p.Layout.Member, Mount: p.Layout.Mount, Read: p.Layout.Read, Paging: []vssPaging{}}
			report.Volumes = append(report.Volumes, stats)
			sd.parts = append(sd.parts, &vssMember{name: *p.Layout.Member, length: p.Layout.Length, stats: stats,
				open: func() (io.ReaderAt, func(), error) { return src, func() {}, nil }})
		}
		stream = append(stream, sd)
	}
	layout, err := vssLayoutJSON(h, disks)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	check := vssFileCheck{Format: vssFileCheckFormat, Seed: testVectorSeed, Count: vssFileCheckCount, Files: []vssCheckedFile{}}
	if _, err := vssWriteStream(context.Background(), &out, layout, stream, check, report, make([]byte, imagingBlock)); err != nil {
		t.Fatal(err)
	}
	got := out.Bytes()
	members := map[string][]byte{}
	for _, m := range testMembers(t, got) {
		members[m.name] = m.data
	}
	if members["p/"+testSysDisk+"/2.raw"] != nil || members["p/"+testExtraDisk+"/2.raw"] != nil || !bytes.Equal(members["p/"+testSysDisk+"/3.raw"], windows) {
		t.Fatal("members of the vector differ from the plan")
	}
	const path = "testdata/imaging_vss_stream.tar.gz"
	if os.Getenv("ULRMM_WRITE_VECTORS") == "1" {
		var gz bytes.Buffer
		w, _ := gzip.NewWriterLevel(&gz, gzip.BestCompression)
		w.Write(got)
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, gz.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	file, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	r, err := gzip.NewReader(bytes.NewReader(file))
	if err != nil {
		t.Fatal(err)
	}
	want, err := io.ReadAll(r)
	if err != nil || r.Name != "" || !r.ModTime.IsZero() {
		t.Fatalf("vector file: name %q, time %v, %v", r.Name, r.ModTime, err)
	}
	// the stream bytes, not the compressed ones: flate output may change between Go releases
	if !bytes.Equal(got, want) {
		t.Fatalf("the stream differs from %s (%d bytes, file %d); rewrite it with ULRMM_WRITE_VECTORS=1 only for an intended format change", path, len(got), len(want))
	}
}
