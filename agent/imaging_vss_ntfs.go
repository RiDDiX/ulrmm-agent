// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"bytes"
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"slices"
	"strings"
	"unicode/utf16"

	"www.velocidex.com/golang/go-ntfs/parser"
)

var vssPagingFiles = []string{"pagefile.sys", "hiberfil.sys", "swapfile.sys"}

const (
	ntfsRoot          = 5
	ntfsExtend        = 11
	ntfsFirstUser     = 24
	ntfsAttrList      = 0x20
	ntfsAttrFileName  = 0x30
	ntfsAttrData      = 0x80
	ntfsAttrReparse   = 0xC0
	ntfsAttrLogged    = 0x100
	ntfsAttrEnd       = 0xFFFFFFFF
	ntfsRefMask       = 1<<48 - 1
	vssCheckFileMax   = 64 << 20
	vssCheckRunsMax   = 4096
	vssNTFSPageSize   = 4096
	vssNTFSCachePages = 1024
	// about a millisecond of records between two looks at a stop
	vssNTFSStopEvery = 256
	vssNTFSDepthMax  = 4096
)

// vssNTFSVolume is one NTFS member of the snapshot set for the file checks:
// the volume from its boot sector, its snapshot bitmap and a way to open
// one of its files through the snapshot.
type vssNTFSVolume struct {
	Member   string
	Name     string
	Dev      io.ReaderAt
	Length   int64
	Cluster  int64
	Bitmap   []byte
	Clusters int64
	Open     func(path string) (io.ReadCloser, error)
}

// vssNTFSFacts are what the eligibility rules read from a base file record.
type vssNTFSFacts struct {
	Record     uint64
	Directory  bool
	Reparse    bool
	EFS        bool
	Named      bool
	HasData    bool
	Compressed bool
	Encrypted  bool
	Size       int64
	Paging     bool
}

// vssNTFSEligible: go-ntfs reads WOF, EFS and compressed data wrong or not
// as Windows does, and the server rebuilds a file from its clusters alone.
func vssNTFSEligible(f vssNTFSFacts) bool {
	return f.Record >= ntfsFirstUser && !f.Directory && !f.Reparse && !f.EFS && !f.Named && f.HasData &&
		!f.Compressed && !f.Encrypted && f.Size >= 1 && f.Size <= vssCheckFileMax && !f.Paging
}

// vssClustersUsed tells whether the bitmap marks every cluster of [lcn, lcn+n) used.
func vssClustersUsed(bits []byte, total, lcn, n int64) bool {
	end := lcn + n
	if lcn < 0 || n < 0 || end < lcn || end > total || (end+7)/8 > int64(len(bits)) {
		return false
	}
	for c := lcn; c < end; {
		if c&7 == 0 && c+8 <= end {
			if bits[c>>3] != 0xFF {
				return false
			}
			c += 8
			continue
		}
		if bits[c>>3]&(1<<(c&7)) == 0 {
			return false
		}
		c++
	}
	return true
}

type vssNTFSName struct {
	parent uint64
	seq    uint16
	name   string
}

// vssNTFSNameOf reads a $FILE_NAME value; a name only in the DOS namespace is skipped.
func vssNTFSNameOf(b []byte) (vssNTFSName, bool) {
	if len(b) < 66 || b[65] == 2 || b[64] == 0 || len(b) < 66+2*int(b[64]) {
		return vssNTFSName{}, false
	}
	u := make([]uint16, b[64])
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[66+2*i:])
	}
	ref := binary.LittleEndian.Uint64(b)
	return vssNTFSName{ref & ntfsRefMask, uint16(ref >> 48), string(utf16.Decode(u))}, true
}

// vssNTFSDirect lists the attributes stored in the record itself.
func vssNTFSDirect(e *parser.MFT_ENTRY) []*parser.NTFS_ATTRIBUTE {
	var out []*parser.NTFS_ATTRIBUTE
	size := int64(e.Mft_entry_size())
	for off := int64(e.Attribute_offset()); ; {
		a := e.Profile.NTFS_ATTRIBUTE(e.Reader, off)
		n := int64(a.Length())
		if a.Type().Value == ntfsAttrEnd || n == 0 || off+n > size {
			return out
		}
		out = append(out, a)
		off += n
	}
}

// vssNTFSAll adds the attributes of the extension records an attribute list names.
func vssNTFSAll(ntfs *parser.NTFSContext, e *parser.MFT_ENTRY, direct []*parser.NTFS_ATTRIBUTE) []*parser.NTFS_ATTRIBUTE {
	for _, a := range direct {
		if a.Type().Value == ntfsAttrList {
			return e.EnumerateAttributes(ntfs)
		}
	}
	return direct
}

type vssNTFSDir struct {
	seq uint16
	ok  bool
}

type vssNTFSWalk struct {
	vol  *vssNTFSVolume
	ntfs *parser.NTFSContext
	// directory record: its sequence number and whether it reaches the root outside $Extend
	dirs map[uint64]vssNTFSDir
}

func (w *vssNTFSWalk) nameOf(attrs []*parser.NTFS_ATTRIBUTE) (vssNTFSName, bool) {
	var b [66 + 2*255]byte
	for _, a := range attrs {
		if a.Type().Value != ntfsAttrFileName || !a.IsResident() {
			continue
		}
		n, _ := a.Data(w.ntfs).ReadAt(b[:], 0)
		if name, ok := vssNTFSNameOf(b[:n]); ok {
			return name, true
		}
	}
	return vssNTFSName{}, false
}

// dirOK tells whether directory ref with sequence seq reaches the root outside $Extend.
func (w *vssNTFSWalk) dirOK(ref uint64, seq uint16) bool {
	type link struct {
		ref       uint64
		own, want uint16
	}
	var chain []link
	at := ref
	var top vssNTFSDir
	for {
		if d, hit := w.dirs[at]; hit {
			top = d
			break
		}
		e, err := w.ntfs.GetMFT(int64(at))
		if err != nil || e.Flags().Value&3 != 3 {
			w.dirs[at] = vssNTFSDir{}
			break
		}
		name, found := w.nameOf(vssNTFSAll(w.ntfs, e, vssNTFSDirect(e)))
		if !found {
			w.dirs[at] = vssNTFSDir{}
			break
		}
		chain = append(chain, link{at, e.Sequence_value(), name.seq})
		at = name.parent
		if len(chain) >= vssNTFSDepthMax || slices.ContainsFunc(chain, func(l link) bool { return l.ref == at }) {
			break
		}
	}
	// each directory on the way takes the answer of its parent
	for i := len(chain) - 1; i >= 0; i-- {
		l := chain[i]
		top = vssNTFSDir{l.own, top.ok && top.seq == l.want}
		w.dirs[l.ref] = top
	}
	d := w.dirs[ref]
	return d.ok && d.seq == seq
}

// path is the file's path from the root, from its first name outside the DOS namespace.
func (w *vssNTFSWalk) path(attrs []*parser.NTFS_ATTRIBUTE) (string, bool) {
	name, ok := w.nameOf(attrs)
	if !ok || !w.dirOK(name.parent, name.seq) {
		return "", false
	}
	parts := []string{name.name}
	for at := name.parent; at != ntfsRoot; {
		e, err := w.ntfs.GetMFT(int64(at))
		if err != nil || len(parts) > vssNTFSDepthMax {
			return "", false
		}
		if name, ok = w.nameOf(vssNTFSAll(w.ntfs, e, vssNTFSDirect(e))); !ok {
			return "", false
		}
		parts, at = append(parts, name.name), name.parent
	}
	slices.Reverse(parts)
	return strings.Join(parts, `\`), true
}

// facts reads the eligibility facts of a base file record.
func (w *vssNTFSWalk) facts(record uint64, e *parser.MFT_ENTRY, attrs []*parser.NTFS_ATTRIBUTE) vssNTFSFacts {
	f := vssNTFSFacts{Record: record, Directory: e.Flags().Value&2 != 0}
	for _, a := range attrs {
		switch a.Type().Value {
		case ntfsAttrReparse:
			f.Reparse = true
		case ntfsAttrLogged:
			f.EFS = f.EFS || a.Name() == "$EFS"
		case ntfsAttrData:
			if a.Name() != "" {
				f.Named = true
			} else if a.IsResident() || a.Runlist_vcn_start() == 0 {
				flags := uint64(*a.Flags())
				f.HasData, f.Size, f.Compressed, f.Encrypted = true, a.DataSize(), flags&1 != 0, flags&(1<<14) != 0
			}
		}
	}
	return f
}

type vssNTFSCandidate struct {
	key uint64
	// volume index << 48 | record number
	ref uint64
}

// walk checks every in-use record's runs against the snapshot bitmap and
// collects the order key of every eligible file.
func (w *vssNTFSWalk) walk(vol uint64, mac hash.Hash, checks *vssChecks, out *[]vssNTFSCandidate, stop func() error) error {
	rs := w.ntfs.GetRecordSize()
	mft, err := w.ntfs.GetMFT(0)
	var stream parser.RangeReaderAt
	if err == nil {
		stream, err = parser.OpenStream(w.ntfs, mft, ntfsAttrData, parser.WILDCARD_STREAM_ID, "")
	}
	if err != nil || rs <= 0 {
		return fmt.Errorf("The file table of %s cannot be read: %v.", w.vol.Name, err)
	}
	root, err := w.ntfs.GetMFT(ntfsRoot)
	if err != nil {
		return fmt.Errorf("The root directory of %s cannot be read: %v.", w.vol.Name, err)
	}
	w.dirs = map[uint64]vssNTFSDir{ntfsRoot: {root.Sequence_value(), true}, ntfsExtend: {}}
	raw := make([]byte, rs)
	records := parser.RangeSize(stream) / rs
	for id := int64(0); id < records; id++ {
		if id%vssNTFSStopEvery == 0 {
			if err := stop(); err != nil {
				return err
			}
		}
		e, err := w.ntfs.GetMFT(id)
		if errors.Is(err, parser.EntryTooShortError) {
			// an empty or reserved record; the raw in-use flag decides
			n, rerr := w.ntfs.MFTReader.ReadAt(raw, id*rs)
			if rerr != nil && rerr != io.EOF || n < 24 {
				return fmt.Errorf("Record %d of the file table of %s cannot be read: %v.", id, w.vol.Name, cmp.Or(rerr, io.ErrUnexpectedEOF))
			}
			if string(raw[:4]) != "FILE" || binary.LittleEndian.Uint16(raw[22:])&1 == 0 {
				continue
			}
		}
		if err != nil {
			return fmt.Errorf("Record %d of the file table of %s cannot be read: %v.", id, w.vol.Name, err)
		}
		if e.Flags().Value&1 == 0 {
			continue
		}
		checks.MFT.Records++
		direct := vssNTFSDirect(e)
		for _, a := range direct {
			if a.IsResident() {
				continue
			}
			for _, r := range a.RunList() {
				// a run without a cluster field is sparse or a compression hole
				if r.RelativeUrnOffset == 0 {
					continue
				}
				checks.MFT.Runs++
				if !vssClustersUsed(w.vol.Bitmap, w.vol.Clusters, r.Offset, r.Length) {
					checks.MFT.Violations++
					return fmt.Errorf("Used clusters of %s are marked free in the snapshot bitmap of %s.", w.label(id, e), w.vol.Name)
				}
			}
		}
		if id < ntfsFirstUser || e.Base_record_reference() != 0 || e.Flags().Value&2 != 0 {
			continue
		}
		attrs := vssNTFSAll(w.ntfs, e, direct)
		f := w.facts(uint64(id), e, attrs)
		name, named := w.nameOf(attrs)
		f.Paging = named && name.parent == ntfsRoot && slices.ContainsFunc(vssPagingFiles, func(p string) bool { return strings.EqualFold(p, name.name) })
		if !vssNTFSEligible(f) || !named || !w.dirOK(name.parent, name.seq) {
			continue
		}
		*out = append(*out, vssNTFSCandidate{binary.BigEndian.Uint64(vssOrderKey(mac, uint64(id))), vol<<48 | uint64(id)})
	}
	return nil
}

// label names a record in a failure: its path, or its number.
func (w *vssNTFSWalk) label(id int64, e *parser.MFT_ENTRY) string {
	if base := e.Base_record_reference() & ntfsRefMask; base != 0 {
		if b, err := w.ntfs.GetMFT(int64(base)); err == nil {
			e = b
		}
	}
	if p, ok := w.path(vssNTFSAll(w.ntfs, e, vssNTFSDirect(e))); ok {
		return p
	}
	return fmt.Sprintf("record %d", id)
}

// vssOrderKey is HMAC-SHA256 with the seed over the big-endian record number.
func vssOrderKey(mac hash.Hash, record uint64) []byte {
	mac.Reset()
	mac.Write(binary.BigEndian.AppendUint64(nil, record))
	return mac.Sum(nil)
}

// file gives the record of one chosen file without its SHA-256: runs as
// partition offsets (-1 when sparse) and lengths, up to the size in clusters.
func (w *vssNTFSWalk) file(record uint64) (vssCheckedFile, error) {
	e, err := w.ntfs.GetMFT(int64(record))
	if err != nil {
		return vssCheckedFile{}, err
	}
	attrs := vssNTFSAll(w.ntfs, e, vssNTFSDirect(e))
	path, ok := w.path(attrs)
	if !ok {
		return vssCheckedFile{}, errors.New("no path")
	}
	var extents []*parser.NTFS_ATTRIBUTE
	for _, a := range attrs {
		if a.Type().Value == ntfsAttrData && a.Name() == "" {
			extents = append(extents, a)
		}
	}
	slices.SortStableFunc(extents, func(a, b *parser.NTFS_ATTRIBUTE) int {
		return cmp.Compare(a.Runlist_vcn_start(), b.Runlist_vcn_start())
	})
	if len(extents) == 0 {
		return vssCheckedFile{}, errors.New("no data")
	}
	cs, first := w.ntfs.ClusterSize, extents[0]
	f := vssCheckedFile{Member: w.vol.Member, Record: record, Path: path, Size: first.DataSize(), ClusterSize: cs, Runs: [][2]int64{}}
	if first.IsResident() {
		data := make([]byte, f.Size)
		if n, _ := first.Data(w.ntfs).ReadAt(data, 0); int64(n) != f.Size || len(extents) != 1 {
			return vssCheckedFile{}, errors.New("short resident data")
		}
		s := base64.StdEncoding.EncodeToString(data)
		f.Resident, f.InitSize = &s, f.Size
		return f, nil
	}
	f.InitSize = int64(first.Initialized_size())
	if f.InitSize < 0 || f.InitSize > f.Size {
		return vssCheckedFile{}, errors.New("initialized size beyond the size")
	}
	need, vcn := (f.Size+cs-1)/cs, int64(0)
	for _, x := range extents {
		if need == 0 {
			break
		}
		if x.IsResident() || int64(x.Runlist_vcn_start()) != vcn {
			return vssCheckedFile{}, errors.New("the data extents do not join")
		}
		for _, r := range x.RunList() {
			if need == 0 {
				break
			}
			// the package's own min takes ints
			take, at := r.Length, int64(-1)
			if take > need {
				take = need
			}
			if take <= 0 {
				return vssCheckedFile{}, errors.New("empty run")
			}
			if r.RelativeUrnOffset != 0 {
				if at = r.Offset * cs; r.Offset < 0 || (r.Offset+take)*cs > w.vol.Length {
					return vssCheckedFile{}, errors.New("run outside the volume")
				}
			}
			f.Runs = append(f.Runs, [2]int64{at, take * cs})
			vcn, need = vcn+r.Length, need-take
		}
	}
	if need > 0 || len(f.Runs) > vssCheckRunsMax {
		return vssCheckedFile{}, errors.New("the runs do not fit the record")
	}
	return f, nil
}

// vssHashFile hashes what the snapshot gives for a file, up to limit bytes.
func vssHashFile(open func(string) (io.ReadCloser, error), path string, limit int64, buf []byte, stop func() error) (string, error) {
	rc, err := open(path)
	if err != nil {
		return "", err
	}
	defer rc.Close()
	h, r := sha256.New(), io.LimitReader(rc, limit)
	for {
		if err := stop(); err != nil {
			return "", err
		}
		n, err := r.Read(buf)
		h.Write(buf[:n])
		if err == io.EOF {
			return hex.EncodeToString(h.Sum(nil)), nil
		}
		if err != nil {
			return "", err
		}
	}
}

// vssFileChecks walks the file table of every NTFS member against its
// snapshot bitmap and hashes the count eligible files with the smallest
// order keys; a file that cannot be opened or read gives way to the next key.
func vssFileChecks(vols []vssNTFSVolume, seed string, count int, stop func() error) (check vssFileCheck, checks vssChecks, err error) {
	check = vssFileCheck{Format: vssFileCheckFormat, Seed: seed, Count: count, Files: []vssCheckedFile{}}
	key, err := hex.DecodeString(seed)
	if err != nil || len(key) == 0 {
		return check, checks, errors.New("The file check seed is invalid.")
	}
	// the parser reads data of the snapshot; a malformed structure must fail the run, not the child
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("The file table walk failed: %v.", r)
		}
	}()
	mac := hmac.New(sha256.New, key)
	walks := make([]*vssNTFSWalk, len(vols))
	var candidates []vssNTFSCandidate
	for i := range vols {
		v := &vols[i]
		pr, err := parser.NewPagedReader(io.NewSectionReader(v.Dev, 0, v.Length), vssNTFSPageSize, vssNTFSCachePages)
		if err != nil {
			return check, checks, err
		}
		ntfs, err := parser.GetNTFSContext(pr, 0)
		if err != nil {
			return check, checks, fmt.Errorf("The file table of %s cannot be opened: %v.", v.Name, err)
		}
		if ntfs.ClusterSize != v.Cluster {
			return check, checks, fmt.Errorf("The boot sector of %s gives clusters of %d bytes, its volume data %d.", v.Name, ntfs.ClusterSize, v.Cluster)
		}
		walks[i] = &vssNTFSWalk{vol: v, ntfs: ntfs}
		if err := walks[i].walk(uint64(i), mac, &checks, &candidates, stop); err != nil {
			return check, checks, err
		}
		ntfs.Purge()
	}
	slices.SortFunc(candidates, func(a, b vssNTFSCandidate) int {
		if c := cmp.Compare(a.key, b.key); c != 0 {
			return c
		}
		if c := bytes.Compare(vssOrderKey(mac, a.ref&ntfsRefMask), vssOrderKey(mac, b.ref&ntfsRefMask)); c != 0 {
			return c
		}
		return cmp.Compare(a.ref>>48, b.ref>>48)
	})
	checks.FileCheck.Eligible, check.Eligible = len(candidates), len(candidates)
	buf := make([]byte, 1<<20)
	for _, c := range candidates {
		if len(check.Files) == count {
			break
		}
		w := walks[c.ref>>48]
		f, err := w.file(c.ref & ntfsRefMask)
		if err == nil {
			f.SHA256, err = vssHashFile(w.vol.Open, f.Path, f.Size+1, buf, stop)
		}
		if serr := stop(); serr != nil {
			return check, checks, serr
		}
		if err != nil {
			checks.FileCheck.Skipped++
			continue
		}
		check.Files = append(check.Files, f)
	}
	checks.FileCheck.Chosen = len(check.Files)
	return check, checks, nil
}
