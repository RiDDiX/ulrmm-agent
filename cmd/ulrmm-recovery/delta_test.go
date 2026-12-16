// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDeltaSparseAndSector(t *testing.T) {
	t.Parallel()
	for _, sector := range []int64{512, 4096} {
		data := make([]byte, blockSize*2+4096)
		rand.Read(data[:blockSize])
		last := data[blockSize*2:]
		rand.Read(last)
		path := filepath.Join(t.TempDir(), "target")
		if e := os.WriteFile(path, data, 0600); e != nil {
			t.Fatal(e)
		}
		f, e := os.OpenFile(path, os.O_RDWR, 0600)
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		if _, e = f.WriteAt([]byte{1}, blockSize); e != nil {
			t.Fatal(e)
		}
		m := manifest{Size: int64(len(data)), Sector: sector, Settings: options{Delta: true}}
		if e = json.Unmarshal([]byte(`{"partitions":[{"offset":0}]}`), &m); e != nil {
			t.Fatal(e)
		}
		get := func(idx int64, hash string, n int) ([]byte, error) {
			buf := data[int(idx)*blockSize : int(idx)*blockSize+n]
			if checksum(buf) == hash {
				return nil, nil
			}
			return buf, nil
		}
		var st stats
		if restoreDisk(f, m.Size, 4608-sector, m, get, &st) == nil || st.Written != 0 {
			t.Fatal("mixed sectors accepted")
		}
		if e = restoreDisk(f, m.Size, sector, m, get, &st); e != nil {
			t.Fatal(e)
		}
		restored, e := os.ReadFile(path)
		if e != nil || !bytes.Equal(restored, data) || st.Compared != 3 || st.Written != 1 || st.Skipped != 2 || st.Saved != blockSize+4096 {
			t.Fatal(st, e)
		}
		if _, e = f.WriteAt(make([]byte, 4096), 0); e != nil {
			t.Fatal(e)
		}
		if restoreDisk(f, m.Size, sector, m, get, &stats{}) == nil {
			t.Fatal("blank target accepted")
		}
		m.Settings.FullFallback = true
		st = stats{}
		if e = restoreDisk(f, m.Size, sector, m, get, &st); e != nil || st.Written != 3 || st.Compared != 0 {
			t.Fatal(e, st)
		}
	}
}

func TestPinAndBlockAuth(t *testing.T) {
	t.Parallel()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Recovery-Session") == "" {
			w.WriteHeader(403)
			return
		}
		w.Header().Set("X-Block-SHA256", checksum([]byte("test")))
		if r.Header.Get("X-Block-SHA256") != "" {
			w.WriteHeader(204)
			return
		}
		fmt.Fprint(w, "test")
	}))
	defer server.Close()
	cfg := config{Server: server.URL, Profile: checksum([]byte(rand.Text()))[:36], Token: rand.Text() + rand.Text(), Pin: checksum(nil)}
	s, e := pinned(cfg)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.block(0, "", 4); e == nil {
		t.Fatal("wrong pin accepted")
	}
	cfg.Pin = checksum(server.Certificate().Raw)
	s, e = pinned(cfg)
	if e != nil {
		t.Fatal(e)
	}
	if data, e := s.block(0, "", 4); e != nil || string(data) != "test" {
		t.Fatal(e)
	}
	if _, e = s.block(0, "", 3); e == nil {
		t.Fatal("wrong size")
	}
	if _, e = s.block(0, "wrong", 4); e == nil {
		t.Fatal("mismatched hash")
	}
	if b, e := s.block(0, checksum([]byte("test")), 4); e != nil || b != nil {
		t.Fatal(e)
	}
}

func TestDriverZip(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"viostor/storage.inf", "../unsafe.inf", "bad:stream.inf", "bad.txt"} {
		var buf bytes.Buffer
		z := zip.NewWriter(&buf)
		file, e := z.Create(name)
		if e != nil {
			t.Fatal(e)
		}
		fmt.Fprint(file, "[Version]")
		if e = z.Close(); e != nil {
			t.Fatal(e)
		}
		if unpackPackage(t.TempDir(), buf.Bytes(), checksum(nil)) == nil {
			t.Fatal("digest not checked")
		}
		if e = unpackPackage(t.TempDir(), buf.Bytes(), checksum(buf.Bytes())); (e == nil) != (name == "viostor/storage.inf") {
			t.Fatal(name, e)
		}
	}
}

// Requests wait out 5xx, 429 and a locked backup key; a refusal is final, a
// damaged block gets three tries, and open/ repeats only what it did not spend.
// Not parallel: it reads the console.
func TestRequestRetry(t *testing.T) {
	var mu sync.Mutex
	var codes []int
	hits := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		code := 200
		if len(codes) > 0 {
			code, codes = codes[0], codes[1:]
		}
		mu.Unlock()
		w.Header().Set("X-Block-SHA256", checksum([]byte("test")))
		if code == 0 {
			code = 200
			w.Header().Set("X-Block-SHA256", checksum(nil))
		}
		w.WriteHeader(code)
		fmt.Fprint(w, "test")
	}))
	defer server.Close()
	s, e := pinned(config{Server: server.URL, Profile: checksum([]byte(rand.Text()))[:36], Token: rand.Text() + rand.Text(), Pin: checksum(server.Certificate().Raw)})
	if e != nil {
		t.Fatal(e)
	}
	s.retryBase, s.lockPoll, s.retryFor = time.Millisecond, time.Millisecond, 300*time.Millisecond
	run := func(call func() (int, error), next ...int) (int, int, error) {
		mu.Lock()
		codes, hits = next, 0
		mu.Unlock()
		code, e := call()
		mu.Lock()
		defer mu.Unlock()
		return hits, code, e
	}
	block := func() (int, error) {
		data, e := s.block(0, "", 4)
		if e == nil && string(data) != "test" {
			e = fmt.Errorf("block %q", data)
		}
		return 0, e
	}
	op := func(op string, body []byte) func() (int, error) {
		return func() (int, error) {
			a, e := s.fetch(op, "", body, 4096)
			return a.code, e
		}
	}
	stdout := os.Stdout
	out, console, e := os.Pipe()
	if e != nil {
		t.Fatal(e)
	}
	os.Stdout = console
	n, _, e := run(block, 423, 423, 423)
	os.Stdout = stdout
	console.Close()
	text, _ := io.ReadAll(out)
	if e != nil || n != 4 || strings.Count(string(text), "is locked") != 1 || strings.Count(string(text), "unlocked") != 1 {
		t.Fatal(n, e, string(text))
	}
	for _, c := range []struct {
		call       func() (int, error)
		codes      []int
		hits, code int
		fails      bool
	}{
		{block, []int{503, 429, 502}, 4, 0, false},
		{block, []int{403}, 1, 0, true},
		{block, []int{404}, 1, 0, true},
		{block, []int{0, 0}, 3, 0, false},
		{block, []int{0, 0, 0}, 3, 0, true},
		{block, slices.Repeat([]int{503}, 10000), 0, 0, true},
		{op("open/", nil), []int{502}, 1, 502, false},
		{op("open/", nil), []int{423, 429}, 3, 200, false},
		{op("manifest/", nil), []int{423, 500}, 3, 200, false},
		{op("complete/", []byte("{}")), []int{503, 204}, 2, 204, false},
	} {
		n, code, e := run(c.call, c.codes...)
		if (e != nil) != c.fails || c.hits != 0 && n != c.hits || code != c.code {
			t.Fatal(c.codes[:min(len(c.codes), 3)], n, code, e)
		}
	}
}
