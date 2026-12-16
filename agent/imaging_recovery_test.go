// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"time"
)

func recoveryTar(t *testing.T, name string, kind byte) *bytes.Buffer {
	t.Helper()
	buf := new(bytes.Buffer)
	z := gzip.NewWriter(buf)
	tw := tar.NewWriter(z)
	h := &tar.Header{Name: name, Mode: 0640, Typeflag: kind, Uid: os.Getuid(), Gid: os.Getgid(), ModTime: time.Unix(1693333333, 0)}
	if kind == tar.TypeReg {
		h.Size = 4
	} else {
		h.Linkname = "../../etc/shadow"
	}
	if e := tw.WriteHeader(h); e != nil {
		t.Fatal(e)
	}
	if h.Size > 0 {
		if _, e := tw.Write([]byte("data")); e != nil {
			t.Fatal(e)
		}
	}
	if e := tw.Close(); e != nil {
		t.Fatal(e)
	}
	if e := z.Close(); e != nil {
		t.Fatal(e)
	}
	return buf
}

func TestRecoveryConflictAndTraversal(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	name := filepath.Join(dir, "child")
	report := pushReport{}
	run := func(mode, path string) error {
		return restoreArchive(recoveryTar(t, path, tar.TypeReg), dir, mode, &report)
	}
	if e := run("custom_target_dir", "child"); e != nil {
		t.Fatal(e)
	}
	st, e := os.Stat(name)
	if e != nil || st.ModTime().Unix() != 1693333333 || runtime.GOOS != "windows" && st.Mode().Perm() != 0640 {
		t.Fatal(e, st)
	}
	if e = os.WriteFile(name, []byte("existing"), 0600); e != nil {
		t.Fatal(e)
	}
	if run("skip", "child") != nil || run("rename", "child") != nil {
		t.Fatal(report)
	}
	data, _ := os.ReadFile(name)
	other, _ := os.ReadFile(name + ".restored-1")
	if string(data) != "existing" || string(other) != "data" || run("overwrite", "child") != nil || report.Written != 3 || report.Skipped != 1 {
		t.Fatal(report)
	}
	if restoreArchive(recoveryTar(t, "link", tar.TypeSymlink), dir, "overwrite", &report) == nil {
		t.Fatal("symlink accepted")
	}
	for _, bad := range []string{"../outside", "/tmp/denied", "folder/../../../bad"} {
		if run("overwrite", bad) == nil {
			t.Fatal(bad)
		}
	}
	outside := t.TempDir()
	if os.Symlink(outside, filepath.Join(dir, "away")) == nil {
		if run("overwrite", "away/over") == nil {
			t.Fatal("escaped root")
		}
		if _, e = os.Stat(filepath.Join(outside, "over")); !os.IsNotExist(e) {
			t.Fatal(e)
		}
	}
}

// ":" and "\" are plain name characters on unix (dpkg's libc6:amd64.list);
// Windows cannot hold them and refuses the entry.
func TestRecoveryColonAndBackslashNames(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, name := range []string{"info/libc6:amd64.list", `back\slash.txt`, `..\escape`} {
		report := pushReport{}
		err := restoreArchive(recoveryTar(t, name, tar.TypeReg), dir, "overwrite", &report)
		data, _ := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		if runtime.GOOS == "windows" {
			if err == nil || data != nil {
				t.Fatal(name, "accepted")
			}
			continue
		}
		if err != nil || string(data) != "data" || report.Written != 1 {
			t.Fatal(name, err, string(data), report)
		}
	}
	if entries, _ := os.ReadDir(filepath.Dir(dir)); len(entries) != 1 {
		t.Fatal("restore wrote outside its folder", entries)
	}
}

func TestRecoveryInterruptedWrite(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := restoreEntry(root, bytes.NewReader([]byte("truncated")), &tar.Header{Size: 1024}, "target", "overwrite"); err == nil {
		t.Fatal("short restore succeeded")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("partial restore left on disk", entries, err)
	}
}

// The restore stream outlasts the API client's timeout, which still bounds
// the sealed command before it and the report after it.
func TestRecoveryStreamOutlastsClientTimeout(t *testing.T) {
	a, cmd := sec2Agent(t, loadVectors(t))
	dir, id := t.TempDir(), "123e4567-e89b-12d3-a456-426614174000"
	archive := recoveryTar(t, "slow.txt", tar.TypeReg).Bytes()
	reports := make(chan map[string]any, 1)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			var report map[string]any
			json.NewDecoder(r.Body).Decode(&report)
			reports <- report
			w.WriteHeader(204)
		case r.URL.Query().Get("job") == id:
			for part := range slices.Chunk(archive, len(archive)/5+1) {
				time.Sleep(300 * time.Millisecond)
				w.Write(part)
				w.(http.Flusher).Flush()
			}
		default:
			plain, _ := json.Marshal(map[string]string{"id": id, "directory": dir, "conflict": "skip"})
			w.Header().Set(sealMarker, "1")
			w.Write(sealAnswer(t, a, cmd, r.URL.Path, plain))
		}
	}))
	t.Cleanup(ts.Close)
	a.ApiURL, a.Cert, a.BaseURL = "127.0.0.1", writeCA(t, ts), ts.URL
	a.rClient = a.newAPIClient(ts.URL, nil).SetTimeout(time.Second)
	if err := a.receiveRecovery(context.Background(), "/api/v3/"+a.AgentID+"/imaging/recovery/"); err != nil {
		t.Fatal(err)
	}
	report := <-reports
	if data, _ := os.ReadFile(filepath.Join(dir, "slow.txt")); string(data) != "data" || report["ok"] != true || report["files_written"] != 1.0 {
		t.Fatal(string(data), report)
	}
}

// The stall guard restarts with every byte and ends a download that stops,
// before or after its answer began.
func TestStreamStall(t *testing.T) {
	old := streamStall
	streamStall = 500 * time.Millisecond
	t.Cleanup(func() { streamStall = old })
	payload := bytes.Repeat([]byte("driver"), 1000)
	release := make(chan struct{})
	a := apiAgent(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("id") {
		case "slow":
			for part := range slices.Chunk(payload, len(payload)/6) {
				time.Sleep(100 * time.Millisecond)
				w.Write(part)
				w.(http.Flusher).Flush()
			}
			return
		case "body":
			w.Write(payload[:10])
			w.(http.Flusher).Flush()
		}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	t.Cleanup(func() { close(release) })
	a.BaseURL = a.rClient.BaseURL
	sum := sha256.Sum256(payload)
	dir := t.TempDir()
	if err := a.driverDownload(context.Background(), "/d/", dir, "slow", signedDriver{Size: int64(len(payload)), SHA256: hex.EncodeToString(sum[:])}); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(filepath.Join(dir, "package")); !bytes.Equal(data, payload) {
		t.Fatal("driver package differs")
	}
	r, err := a.streamGet(context.Background(), "/d/", "id", "body")
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.ReadAll(r.RawBody())
	r.RawBody().Close()
	if !errors.Is(err, errStreamStalled) {
		t.Fatal(err)
	}
	if _, err = a.streamGet(context.Background(), "/d/", "id", "late"); !errors.Is(err, errStreamStalled) {
		t.Fatal(err)
	}
}
