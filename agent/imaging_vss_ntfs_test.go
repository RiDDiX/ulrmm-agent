// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"www.velocidex.com/golang/go-ntfs/parser"
)

const (
	testNTFSMember = "p/d0/2.raw"
	testNTFSSeed   = "00112233445566778899aabbccddeeff"
)

type testNTFSManifest struct {
	Volume struct {
		ClusterSize   int64 `json:"cluster_size"`
		TotalClusters int64 `json:"total_clusters"`
	} `json:"volume"`
	Files []struct {
		Path       string `json:"path"`
		Size       int64  `json:"size"`
		SHA256     string `json:"sha256"`
		Compressed bool   `json:"compressed"`
		Deleted    bool   `json:"deleted"`
		Record     []struct {
			Record int64 `json:"record"`
		} `json:"mft_record"`
	} `json:"files"`
}

// testNTFS loads the fixture: the image holds the NTFS volume alone, its
// boot sector at byte 0, without a partition table.
func testNTFS(t *testing.T) ([]byte, []byte, testNTFSManifest) {
	t.Helper()
	gz, err := os.ReadFile("testdata/ntfs-tiny.img.gz")
	if err != nil {
		t.Fatal(err)
	}
	r, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	img, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	bitmap, err := os.ReadFile("testdata/ntfs-tiny.bitmap")
	if err != nil {
		t.Fatal(err)
	}
	var m testNTFSManifest
	data, err := os.ReadFile("testdata/ntfs-tiny.json")
	if err == nil {
		err = json.Unmarshal(data, &m)
	}
	if err != nil {
		t.Fatal(err)
	}
	if string(img[3:11]) != "NTFS    " || m.Volume.ClusterSize != 4096 {
		t.Fatalf("fixture: %q, clusters of %d bytes", img[3:11], m.Volume.ClusterSize)
	}
	return img, bitmap, m
}

// testNTFSVolume reads the files through go-ntfs, which the lab found
// byte-identical to Windows for every kind the rules let through.
func testNTFSVolume(t *testing.T, img, bitmap []byte, m testNTFSManifest) vssNTFSVolume {
	t.Helper()
	files, err := parser.GetNTFSContext(bytes.NewReader(img), 0)
	if err != nil {
		t.Fatal(err)
	}
	return vssNTFSVolume{Member: testNTFSMember, Name: "X:", Dev: bytes.NewReader(img), Length: int64(len(img)), Cluster: m.Volume.ClusterSize,
		Bitmap: bitmap, Clusters: m.Volume.TotalClusters,
		Open: func(path string) (io.ReadCloser, error) {
			st, err := parser.GetDataForPath(files, path)
			if err != nil {
				return nil, err
			}
			return io.NopCloser(io.NewSectionReader(st, 0, parser.RangeSize(st))), nil
		}}
}

func noStop() error { return nil }

func testChecks(t *testing.T, vols []vssNTFSVolume, seed string, count int) (vssFileCheck, vssChecks) {
	t.Helper()
	check, checks, err := vssFileChecks(vols, seed, count, noStop)
	if err != nil {
		t.Fatal(err)
	}
	return check, checks
}

func testFile(check vssFileCheck, path string) *vssCheckedFile {
	for i := range check.Files {
		if check.Files[i].Path == path {
			return &check.Files[i]
		}
	}
	return nil
}

// testRecord opens a file of the fixture with the walk's own reader.
func testRecord(t *testing.T, vol *vssNTFSVolume, path string) (*vssNTFSWalk, *parser.MFT_ENTRY) {
	t.Helper()
	ntfs, err := parser.GetNTFSContext(vol.Dev, 0)
	if err != nil {
		t.Fatal(err)
	}
	root, err := ntfs.GetMFT(ntfsRoot)
	if err != nil {
		t.Fatal(err)
	}
	e, err := root.Open(ntfs, path)
	if err != nil {
		t.Fatal(path, err)
	}
	return &vssNTFSWalk{vol: vol, ntfs: ntfs, dirs: map[uint64]vssNTFSDir{ntfsRoot: {root.Sequence_value(), true}, ntfsExtend: {}}}, e
}

func TestMFTWalkFixture(t *testing.T) {
	img, bitmap, m := testNTFS(t)
	vol := testNTFSVolume(t, img, bitmap, m)
	check, checks := testChecks(t, []vssNTFSVolume{vol}, testNTFSSeed, 64)
	// the in-use records counted straight from the raw $MFT stream
	ntfs, _ := parser.GetNTFSContext(bytes.NewReader(img), 0)
	mft, _ := ntfs.GetMFT(0)
	st, err := parser.OpenStream(ntfs, mft, ntfsAttrData, parser.WILDCARD_STREAM_ID, "")
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, parser.RangeSize(st))
	st.ReadAt(raw, 0)
	var inUse int64
	for off := 0; off+1024 <= len(raw); off += 1024 {
		if string(raw[off:off+4]) == "FILE" && binary.LittleEndian.Uint16(raw[off+22:])&1 != 0 {
			inUse++
		}
	}
	if checks.MFT.Records != inUse || inUse < 30 || checks.MFT.Runs < 10 || checks.MFT.Violations != 0 {
		t.Fatalf("walk %+v, %d records in use", checks.MFT, inUse)
	}
	if checks.FileCheck.Eligible != check.Eligible || checks.FileCheck.Chosen != len(check.Files) || checks.FileCheck.Skipped != 0 ||
		check.Eligible != len(check.Files) || check.Count != 64 || check.Seed != testNTFSSeed {
		t.Fatalf("selection %+v, %d files, eligible %d", checks.FileCheck, len(check.Files), check.Eligible)
	}
	for _, mf := range m.Files {
		f := testFile(check, mf.Path)
		switch {
		case mf.Deleted:
			if f != nil {
				t.Errorf("%s: deleted but chosen", mf.Path)
			}
			e, err := ntfs.GetMFT(mf.Record[0].Record)
			if err != nil || e.Flags().Value&1 != 0 {
				t.Errorf("%s: record %d in use", mf.Path, mf.Record[0].Record)
			}
		case mf.Compressed:
			w, e := testRecord(t, &vol, mf.Path)
			if facts := w.facts(0, e, vssNTFSAll(w.ntfs, e, vssNTFSDirect(e))); f != nil || !facts.Compressed || facts.Size != mf.Size {
				t.Errorf("%s: chosen %v, facts %+v", mf.Path, f != nil, facts)
			}
		case f == nil:
			t.Errorf("%s: not found", mf.Path)
		case f.Size != mf.Size || f.SHA256 != mf.SHA256 || f.Member != testNTFSMember || f.ClusterSize != 4096:
			t.Errorf("%s: %+v, want size %d sha256 %s", mf.Path, f, mf.Size, mf.SHA256)
		}
	}
	if f := testFile(check, "resident.txt"); f == nil || f.Resident == nil || len(f.Runs) != 0 {
		t.Fatalf("resident file: %+v", f)
	}
	if f := testFile(check, "sparse.bin"); f == nil || !slices.ContainsFunc(f.Runs, func(r [2]int64) bool { return r[0] < 0 }) {
		t.Fatalf("sparse file without a sparse run: %+v", f)
	}
}

func TestMFTCheckFailsOnFreeCluster(t *testing.T) {
	img, bitmap, m := testNTFS(t)
	vol := testNTFSVolume(t, img, bitmap, m)
	check, _ := testChecks(t, []vssNTFSVolume{vol}, testNTFSSeed, 64)
	f := testFile(check, "plain-multi.bin")
	if f == nil || len(f.Runs) == 0 || f.Runs[0][0] < 0 {
		t.Fatalf("plain file: %+v", f)
	}
	c := f.Runs[0][0]/4096 + 1
	vol.Bitmap = slices.Clone(bitmap)
	vol.Bitmap[c>>3] &^= 1 << (c & 7)
	_, checks, err := vssFileChecks([]vssNTFSVolume{vol}, testNTFSSeed, 64, noStop)
	if err == nil || err.Error() != "Used clusters of plain-multi.bin are marked free in the snapshot bitmap of X:." || checks.MFT.Violations != 1 {
		t.Fatalf("cleared cluster %d: %v, %+v", c, err, checks.MFT)
	}
	// a stop ends the walk with its own error
	stopped := errors.New("stopped")
	if _, _, err := vssFileChecks([]vssNTFSVolume{testNTFSVolume(t, img, bitmap, m)}, testNTFSSeed, 64, func() error { return stopped }); err != stopped {
		t.Fatalf("stop: %v", err)
	}
}

func TestSeedSelectionDeterministic(t *testing.T) {
	img, bitmap, m := testNTFS(t)
	vol := testNTFSVolume(t, img, bitmap, m)
	records := func(seed string, count int) []uint64 {
		check, _ := testChecks(t, []vssNTFSVolume{vol}, seed, count)
		var out []uint64
		for _, f := range check.Files {
			out = append(out, f.Record)
		}
		return out
	}
	all := records(testNTFSSeed, 64)
	if len(all) != 5 {
		t.Fatalf("%d eligible files", len(all))
	}
	// the chosen files are the smallest keys, computed here on their own
	key, _ := hex.DecodeString(testNTFSSeed)
	order := slices.Clone(all)
	slices.SortFunc(order, func(a, b uint64) int {
		mac := func(r uint64) []byte {
			h := hmac.New(sha256.New, key)
			h.Write(binary.BigEndian.AppendUint64(nil, r))
			return h.Sum(nil)
		}
		return bytes.Compare(mac(a), mac(b))
	})
	first := records(testNTFSSeed, 3)
	if !slices.Equal(first, order[:3]) || !slices.Equal(first, records(testNTFSSeed, 3)) || !slices.Equal(all, order) {
		t.Fatalf("seed %s: %v, keys order %v", testNTFSSeed, first, order)
	}
	if other := records(strings.Repeat("5a", 16), 3); slices.Equal(other, first) {
		t.Fatalf("another seed chose the same files %v", other)
	}
	// a file that cannot be opened gives way to the next key
	one, _ := testChecks(t, []vssNTFSVolume{vol}, testNTFSSeed, 1)
	open, refused := vol.Open, one.Files[0].Path
	vol.Open = func(path string) (io.ReadCloser, error) {
		if path == refused {
			return nil, os.ErrPermission
		}
		return open(path)
	}
	check, checks := testChecks(t, []vssNTFSVolume{vol}, testNTFSSeed, 3)
	var got []uint64
	for _, f := range check.Files {
		got = append(got, f.Record)
	}
	if !slices.Equal(got, order[1:4]) || checks.FileCheck.Skipped != 1 || checks.FileCheck.Chosen != 3 {
		t.Fatalf("skipped first: %v, %+v", got, checks.FileCheck)
	}
}

func TestEligibilityRules(t *testing.T) {
	plain := vssNTFSFacts{Record: 70, HasData: true, Size: 824}
	if !vssNTFSEligible(plain) {
		t.Fatal("plain file not eligible")
	}
	for name, change := range map[string]func(*vssNTFSFacts){
		"system record":  func(f *vssNTFSFacts) { f.Record = 23 },
		"directory":      func(f *vssNTFSFacts) { f.Directory = true },
		"reparse or WOF": func(f *vssNTFSFacts) { f.Reparse = true },
		"WOF stream":     func(f *vssNTFSFacts) { f.Named = true },
		"EFS stream":     func(f *vssNTFSFacts) { f.EFS = true },
		"encrypted":      func(f *vssNTFSFacts) { f.Encrypted = true },
		"compressed":     func(f *vssNTFSFacts) { f.Compressed = true },
		"no data":        func(f *vssNTFSFacts) { f.HasData = false },
		"empty":          func(f *vssNTFSFacts) { f.Size = 0 },
		"over 64 MiB":    func(f *vssNTFSFacts) { f.Size = 64<<20 + 1 },
		"paging file":    func(f *vssNTFSFacts) { f.Paging = true },
	} {
		f := plain
		change(&f)
		if vssNTFSEligible(f) {
			t.Errorf("%s: eligible", name)
		}
	}
	if f := (vssNTFSFacts{Record: 24, HasData: true, Size: 64 << 20}); !vssNTFSEligible(f) {
		t.Error("64 MiB file not eligible")
	}
	img, bitmap, m := testNTFS(t)
	vol := testNTFSVolume(t, img, bitmap, m)
	for path, want := range map[string]vssNTFSFacts{
		"compressed.txt": {HasData: true, Size: 131072, Compressed: true},
		"sparse.bin":     {HasData: true, Size: 262144},
		"tree":           {Directory: true},
	} {
		w, e := testRecord(t, &vol, path)
		got := w.facts(0, e, vssNTFSAll(w.ntfs, e, vssNTFSDirect(e)))
		if got != want {
			t.Errorf("%s: %+v, want %+v", path, got, want)
		}
	}
	// a name only in the DOS namespace is no path component
	name := make([]byte, 66+4)
	name[64], name[65] = 2, 2
	if _, ok := vssNTFSNameOf(name); ok {
		t.Error("DOS name taken")
	}
	name[65] = 1
	binary.LittleEndian.PutUint64(name, 3<<48|ntfsRoot)
	copy(name[66:], []byte{'a', 0, 'b', 0})
	if n, ok := vssNTFSNameOf(name); !ok || n != (vssNTFSName{ntfsRoot, 3, "ab"}) {
		t.Errorf("name %+v", n)
	}
	// $Extend and a stale parent reference are not resolvable
	w, _ := testRecord(t, &vol, "tree")
	if w.dirOK(ntfsExtend, 0) || !w.dirOK(ntfsRoot, w.dirs[ntfsRoot].seq) || w.dirOK(ntfsRoot, w.dirs[ntfsRoot].seq+1) {
		t.Error("directory resolution")
	}
	if !vssClustersUsed([]byte{0xFF, 0x01}, 9, 0, 9) || vssClustersUsed([]byte{0xFF, 0x01}, 9, 0, 10) || vssClustersUsed([]byte{0xFE}, 8, 0, 1) {
		t.Error("cluster check")
	}
}

func TestInitSizeRecorded(t *testing.T) {
	img, bitmap, m := testNTFS(t)
	check, _ := testChecks(t, []vssNTFSVolume{testNTFSVolume(t, img, bitmap, m)}, testNTFSSeed, 64)
	f := testFile(check, "extended.bin")
	if f == nil || f.InitSize != 5000 || f.Size != 300000 || f.Resident != nil {
		t.Fatalf("extended file: %+v", f)
	}
	var total int64
	for _, r := range f.Runs {
		total += r[1]
	}
	// the clusters after the written bytes hold old data, which must not count
	if total != (300000+4095)/4096*4096 {
		t.Fatalf("runs cover %d bytes", total)
	}
}

// TestFileCheckRecordPassesServerRules writes the stream as the child does,
// free clusters cleared, and applies the server's rules and rebuild to it.
func TestFileCheckRecordPassesServerRules(t *testing.T) {
	img, bitmap, m := testNTFS(t)
	check, _ := testChecks(t, []vssNTFSVolume{testNTFSVolume(t, img, bitmap, m)}, testNTFSSeed, 32)
	mask, err := newVSSMask(bitmap, m.Volume.TotalClusters, 4096, int64(len(img)))
	if err != nil {
		t.Fatal(err)
	}
	stats := &vssVolumeStats{Member: testNTFSMember, Paging: []vssPaging{}}
	member := &vssMember{name: testNTFSMember, length: int64(len(img)), mask: mask, stats: stats,
		open: func() (io.ReaderAt, func(), error) { return bytes.NewReader(img), func() {}, nil }}
	report := &vssReport{Format: 1, Writers: []vssWriter{}, Volumes: []*vssVolumeStats{stats}, Retries: []vssRetry{}, Warnings: []string{}}
	var out bytes.Buffer
	disks := []vssStreamDisk{{key: "d0", head: make([]byte, 4096), backup: make([]byte, 4096), parts: []*vssMember{member}}}
	trailer, err := vssWriteStream(context.Background(), &out, []byte("{}"), disks, check, report, make([]byte, imagingBlock))
	if err != nil {
		t.Fatal(err)
	}
	stream := out.Bytes()
	if stats.ZeroBytes == 0 {
		t.Fatal("no free cluster was cleared")
	}
	members := map[string][2]int64{}
	for _, mm := range report.Members {
		members[mm.Name] = [2]int64{mm.Offset, mm.Size}
	}
	loc := trailer.FileCheck
	dec := json.NewDecoder(bytes.NewReader(stream[loc.Offset : loc.Offset+loc.Size]))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil || loc.Size > 1<<20 {
		t.Fatal(err, loc)
	}
	num := func(v any, low, high int64) (int64, bool) {
		n, ok := v.(json.Number)
		if !ok || strings.ContainsAny(n.String(), ".eE") {
			return 0, false
		}
		i, err := n.Int64()
		return i, err == nil && low <= i && i <= high
	}
	const big = 1<<63 - 1
	files, _ := doc["files"].([]any)
	_, eligible := num(doc["eligible"], 0, big)
	if format, ok := num(doc["format"], 1, 1); !ok || format != 1 || doc["seed"] != testNTFSSeed || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(testNTFSSeed) ||
		!eligible || files == nil || len(files) > 64 || len(files) != 5 {
		t.Fatalf("record %v", doc)
	}
	digest := regexp.MustCompile(`^[0-9a-f]{64}$`)
	want := map[string]string{}
	for _, mf := range m.Files {
		want[mf.Path] = mf.SHA256
	}
	matched := 0
	for _, raw := range files {
		f, _ := raw.(map[string]any)
		name, _ := f["member"].(string)
		at, inStream := members[name]
		path, _ := f["path"].(string)
		_, recordOK := num(f["record"], 0, big)
		size, sizeOK := num(f["size"], 0, 64<<20)
		init, initOK := num(f["init_size"], 0, size)
		cluster, clusterOK := num(f["cluster_size"], 1, imagingBlock)
		resident, hasResident := f["resident"]
		runs, runsOK := f["runs"].([]any)
		sum, _ := f["sha256"].(string)
		if !inStream || !recordOK || len([]rune(path)) > 32767 || !sizeOK || !initOK || !clusterOK || !hasResident || !runsOK || len(runs) > 4096 || !digest.MatchString(sum) {
			t.Fatalf("file %v", f)
		}
		h := sha256.New()
		if resident != nil {
			s, _ := resident.(string)
			data, err := base64.StdEncoding.Strict().DecodeString(s)
			if err != nil || len(s) > 1<<20 || len(runs) != 0 || int64(len(data)) < size {
				t.Fatalf("%s: resident %v", path, f)
			}
			h.Write(data[:init])
			h.Write(make([]byte, size-init))
		} else {
			var total, pos int64
			for _, r := range runs {
				pair, _ := r.([]any)
				if len(pair) != 2 {
					t.Fatalf("%s: run %v", path, r)
				}
				length, ok := num(pair[1], 1, big)
				if !ok || length%cluster != 0 {
					t.Fatalf("%s: run %v", path, r)
				}
				var off int64
				if pair[0] != nil {
					if off, ok = num(pair[0], 0, big); !ok || off < at[0] || off+length > at[0]+at[1] {
						t.Fatalf("%s: run %v outside member %v", path, r, at)
					}
				}
				total += length
				n := min64(length, size-pos)
				if n <= 0 {
					continue
				}
				keep := max(0, min64(n, init-pos))
				var data []byte
				if pair[0] != nil {
					data = stream[off : off+keep]
				}
				h.Write(data)
				h.Write(make([]byte, n-int64(len(data))))
				pos += n
			}
			if total < (size+cluster-1)/cluster*cluster {
				t.Fatalf("%s: runs cover %d of %d bytes", path, total, size)
			}
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != sum {
			t.Errorf("%s: rebuilt %s, recorded %s", path, got, sum)
		}
		if w, ok := want[path]; ok {
			matched++
			if sum != w {
				t.Errorf("%s: recorded %s, Windows %s", path, sum, w)
			}
		}
	}
	if matched != 5 {
		t.Fatalf("%d of the 5 eligible manifest files in the record", matched)
	}
}
