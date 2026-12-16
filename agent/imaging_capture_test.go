// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

type testPattern struct{ chunk int }

func (s *testPattern) Read(b []byte) (int, error) {
	if s.chunk > 640 {
		return 0, io.EOF
	}
	if s.chunk == 640 {
		b = b[:1024]
	}
	for i := range b {
		b[i] = byte(i + s.chunk)
	}
	b[0] = byte(s.chunk >> 8)
	s.chunk++
	return len(b), nil
}
func TestCaptureBoundedCache(t *testing.T) {
	if testing.Short() {
		t.Skip("full 1.25 GiB stream")
	}
	a := testUpdateAgent()
	a.ProgramDir = t.TempDir()
	const image = "01234567-89ab-cdef-0123-456789abcdef"
	const limit = 16 << 20
	claim := imagingClaim{Storage: testStorage(), Run: "test"}
	claim.Capture.CacheMiB = limit >> 20
	r := bareRun(a, claim)
	c, _ := claim.Storage.cipher("none")
	var offset, peak, windows atomic.Int64
	var resume atomic.Bool
	digest := sha256.New()
	var got atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		var used int64
		if err := filepath.WalkDir(a.backupSpool(), func(p string, d fs.DirEntry, e error) error {
			if e != nil {
				return e
			}
			if !d.IsDir() {
				fi, e := d.Info()
				if e != nil {
					return e
				}
				used += fi.Size()
			}
			return nil
		}); err != nil {
			t.Error(err)
		}
		peak.Store(max(used, peak.Load()))
		if used > limit {
			t.Errorf("cache exceeded: %d", used)
		}
		if resume.Load() && q.URL.Path != "/begin/" && q.URL.Path != "/seal/" {
			t.Errorf("unexpected replay after eviction: %s", q.URL.Path)
			w.WriteHeader(400)
			return
		}
		switch q.URL.Path {
		case "/begin/":
			if resume.Load() {
				fmt.Fprintf(w, "{\"offset\":%d}", offset.Load())
				return
			}
			w.WriteHeader(204)
		case "/probe/":
			var request struct{ Parts []struct{ ID string } }
			json.NewDecoder(q.Body).Decode(&request)
			ids := []string{}
			for _, p := range request.Parts {
				ids = append(ids, p.ID)
			}
			json.NewEncoder(w).Encode(map[string]any{"missing": ids})
		case "/part/":
			b, err := io.ReadAll(q.Body)
			if err != nil || len(b) < 72 {
				t.Error("short frame")
				w.WriteHeader(400)
				return
			}
			id, e := hex.DecodeString(q.URL.Query().Get("sha256"))
			if e != nil {
				t.Error(e)
			}
			raw, e := c.Open(nil, b[44:56], b[56:], append(bytes.Clone(b[:56]), id...))
			if e != nil {
				t.Error(e)
			}
			digest.Write(raw)
			w.WriteHeader(201)
		case "/parts/":
			var request struct {
				Offset int64
				Parts  []struct{ I, Size int }
			}
			json.NewDecoder(q.Body).Decode(&request)
			if request.Offset != offset.Load() {
				t.Error("checkpoint gap")
			}
			for _, p := range request.Parts {
				if int64(p.I)*imagingBlock != offset.Load() {
					t.Error("unexpected index")
				}
				offset.Add(int64(p.Size))
			}
			windows.Add(1)
			fmt.Fprintf(w, "{\"offset\":%d}", offset.Load())
		case "/seal/":
			if !resume.Load() {
				w.WriteHeader(400)
				return
			}
			got.Store(fmt.Sprintf("%x", digest.Sum(nil)))
			w.WriteHeader(202)
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	tr := &imagingTransfer{grant: imagingGrant{URL: server.URL + "/", Image: image}, client: server.Client(), run: r}
	r.t = tr
	source := sha256.New()
	m := imagingManifest{Image: image, Codec: "none"}
	if e := tr.upload(t.Context(), m, io.TeeReader(&testPattern{}, source)); e == nil || a.pendingBackup() != image {
		t.Fatal("expected interrupted seal and authenticated tail", e)
	}
	resume.Store(true)
	restarted := bareRun(a, claim)
	restarted.t = &imagingTransfer{grant: tr.grant, client: server.Client(), run: restarted}
	if e := restarted.t.upload(t.Context(), m, nil); e != nil {
		t.Fatal(e)
	}
	if restarted.blocksNew != 641 || restarted.cachePeak.Load() > limit {
		t.Fatal("incorrect restored checkpoint", restarted.blocksNew)
	}
	want := fmt.Sprintf("%x", source.Sum(nil))
	if got.Load() != want || offset.Load() != 640*imagingBlock+1024 || windows.Load() < 80 || peak.Load() == 0 || peak.Load() > r.cachePeak.Load() || r.cachePeak.Load() > limit {
		t.Fatal(got.Load(), want, offset.Load(), windows.Load(), peak.Load())
	}
	if entries, e := os.ReadDir(a.backupSpool()); e != nil || len(entries) != 0 {
		t.Fatal("cache not released")
	}
	t.Logf("bytes=%d disk_peak=%d budgeted=%d windows=%d sha256=%s", offset.Load(), peak.Load(), r.cachePeak.Load(), windows.Load(), want)
}
func TestCaptureArchiveRules(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "docs", "deep"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"docs/deep/ok.txt", "docs/drop.log", "docs/large.txt", "ignore.txt"} {
		data := "text"
		if name == "docs/large.txt" {
			data = "too large"
		}
		if e := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); e != nil {
			t.Fatal(e)
		}
	}
	var buf bytes.Buffer
	e := archiveTree(t.Context(), &buf, dir, captureOptions{Include: []string{"docs/**/*.txt", "docs/*.log"}, Exclude: []string{"*.log"}, MaxSize: 4}, func(string, fs.FileInfo, *tar.Header) (string, error) { return "", nil })
	if e != nil {
		t.Fatal(e)
	}
	tr := tar.NewReader(&buf)
	var found []string
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
		if h.Typeflag == tar.TypeReg {
			found = append(found, h.Name)
		}
	}
	if strings.Join(found, ",") != "docs/deep/ok.txt" {
		t.Fatal(found)
	}
	if _, e := captureMatch("../escape", "escape"); e == nil {
		t.Error("unsafe rule")
	}
}

func TestCaptureAPFS(t *testing.T) {
	if e := tccAccess(func(string) error { return os.ErrPermission }); e == nil || !strings.Contains(e.Error(), "Full Disk Access") {
		t.Fatal(e)
	}
	if e := tccAccess(func(string) error { return nil }); e != nil {
		t.Fatal(e)
	}
	for _, fail := range []bool{false, true} {
		a := testUpdateAgent()
		a.ProgramDir = t.TempDir()
		var order []string
		var tag string
		op := apfsOps{func(root, name string, create bool) error {
			if root != "/data" || !snapshotTag.MatchString(name) {
				t.Fatal(root, name)
			}
			if create {
				tag = name
				order = append(order, "create")
			} else if name == tag {
				order = append(order, "delete")
			} else {
				t.Fatal("unowned APFS snapshot")
			}
			return nil
		}, func(_ context.Context, cmd string, args ...string) (string, error) {
			order = append(order, filepath.Base(cmd))
			if strings.HasSuffix(cmd, "mount_apfs") {
				if args[3] != tag || !strings.Contains(args[1], "rdonly") {
					t.Fatal(args)
				}
				if fail {
					return "", os.ErrPermission
				}
			}
			return "", nil
		}}
		v := newView(captureOptions{})
		_, e := op.mount(t.Context(), a, v, "/data")
		if (e != nil) != fail {
			t.Fatal(e)
		}
		if fail {
			e = v.Close()
		} else {
			e = reapRecords(t.Context(), a, op.drop)
		}
		if e != nil {
			t.Fatal(e)
		}
		if strings.Join(order, ",") != "create,mount_apfs,umount,delete" {
			t.Fatal(order)
		}
	}
}

func TestCaptureCacheReserve(t *testing.T) {
	for _, test := range []struct {
		free       uint64
		used, want int64
	}{
		{256, 0, 16}, {128, 0, 0}, {120, 1, 1}, {130, 5, 7}, {144, 7, 16}} {
		if got := cacheBudget(16<<20, test.used<<20, test.free<<20); got != test.want<<20 {
			t.Fatal(got, test)
		}
	}
}

func TestCaptureArchiveEarlyEOF(t *testing.T) {
	v := newView(captureOptions{})
	v.archive(t.Context(), t.TempDir(), captureOptions{}, func(string, fs.FileInfo, *tar.Header) (string, error) { return "", io.EOF })
	defer v.Close()
	if _, e := io.ReadAll(v); e == nil {
		t.Fatal("truncated archive accepted")
	}
}
