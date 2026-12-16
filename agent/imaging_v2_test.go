// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestPipelineHitsDoNotEnterPacker(t *testing.T) {
	f := newRunFake(t)
	withIngest(f, 4, 8)
	f.manifest.Codec = "zstd"
	data := bytes.Repeat([]byte{7}, imagingBlock)
	f.known[blockID(data)] = true
	tr := f.pipeTransfer()
	if err := tr.upload(t.Context(), f.manifest, bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	if tr.run.nsCompress.Load() != 0 || tr.run.nsEncrypt.Load() != 0 || len(f.storeList()) != 0 {
		t.Fatal("processed a hit")
	}
}

func testStorage() *imagingStorage {
	return &imagingStorage{strings.Repeat("11", 16), strings.Repeat("22", 16), strings.Repeat("33", 32), strings.Repeat("44", 32)}
}

func TestImagingV2BindsHeaderAndID(t *testing.T) {
	c, err := testStorage().cipher("none")
	if err != nil {
		t.Fatal(err)
	}
	p := imagingPart{raw: []byte("private")}
	b1, b2 := c.encrypt(p, p.raw), c.encrypt(p, p.raw)
	if bytes.Equal(b1[44:56], b2[44:56]) || bytes.Contains(b1, p.raw) {
		t.Fatal("repeated nonce or cleartext")
	}
	aad := append(bytes.Clone(b1[:56]), p.sum[:]...)
	if raw, err := c.Open(nil, b1[44:56], b1[56:], aad); err != nil || !bytes.Equal(raw, p.raw) {
		t.Fatal("envelope cannot open")
	}
	for _, i := range []int{9, 25, 40, 56} {
		bad := bytes.Clone(aad)
		bad[i] ^= 1
		if _, e := c.Open(nil, b1[44:56], b1[56:], bad); e == nil {
			t.Fatal("accepted unauthenticated metadata")
		}
	}
}

// A lost local cursor and a committed server checkpoint must not result
// in another source read, probe or PUT, even with repeated chunks.
func TestImagingV2Resume(t *testing.T) {
	for _, hit := range []bool{false, true} {
		t.Run(fmt.Sprint(hit), func(t *testing.T) {
			a := testUpdateAgent()
			a.ProgramDir = t.TempDir()
			const image = "01234567-89ab-cdef-0123-456789abcdef"
			m := imagingManifest{Image: image, Codec: "zstd"}
			data := bytes.Repeat([]byte{5}, imagingBlock)
			k, _ := hex.DecodeString(testStorage().Dedup)
			mac := hmac.New(sha256.New, k)
			mac.Write(data)
			id := hex.EncodeToString(mac.Sum(nil))
			var puts, probes atomic.Int32
			var resumed atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/begin/":
					if resumed.Load() {
						fmt.Fprint(w, "{\"offset\":4194304}")
					} else {
						w.WriteHeader(204)
					}
				case "/probe/":
					probes.Add(1)
					if hit {
						fmt.Fprint(w, "{\"missing\":[]}")
					} else {
						fmt.Fprintf(w, "{\"missing\":[%q]}", id)
					}
				case "/part/":
					puts.Add(1)
					b, _ := io.ReadAll(r.Body)
					if r.URL.Query().Get("sha256") != id || !bytes.HasPrefix(b, []byte("ULBK\x02")) {
						t.Error("wrong envelope or id")
					}
					w.WriteHeader(201)
				case "/parts/":
					fmt.Fprint(w, "{\"offset\":4194304}")
				case "/seal/":
					if !resumed.Load() {
						w.WriteHeader(400)
					} else {
						w.WriteHeader(202)
					}
				default:
					w.WriteHeader(404)
				}
			}))
			defer srv.Close()
			newTransfer := func() *imagingTransfer {
				r := bareRun(a, imagingClaim{Run: "one", Storage: testStorage()})
				tr := &imagingTransfer{grant: imagingGrant{URL: srv.URL + "/", Image: image}, client: srv.Client(), run: r}
				r.t = tr
				return tr
			}
			tr := newTransfer()
			if err := tr.upload(t.Context(), m, io.MultiReader(bytes.NewReader(data), bytes.NewReader(data))); err == nil {
				t.Fatal("expected interrupted seal")
			}
			if hit && (tr.run.nsCompress.Load() != 0 || tr.run.nsEncrypt.Load() != 0) {
				t.Fatal("hit entered compression or encryption")
			}
			if !hit && (tr.run.nsCompress.Load() == 0 || tr.run.nsEncrypt.Load() == 0) {
				t.Fatal("missing timing")
			}
			if a.pendingBackup() != image {
				t.Fatal("missing map")
			}
			if err := os.Remove(filepath.Join(a.backupSpool(), "cursor")); err != nil {
				t.Fatal(err)
			}
			resumed.Store(true)
			restarted := newTransfer()
			if err := restarted.upload(t.Context(), m, nil); err != nil {
				t.Fatal(err)
			}
			if restarted.run.blocksNew != int64(puts.Load()) || probes.Load() != 1 || puts.Load() != map[bool]int32{false: 1, true: 0}[hit] || a.pendingBackup() != "" {
				t.Fatal("retried confirmed data or left journal")
			}
		})
	}
}

func TestImagingV2Control(t *testing.T) {
	r := bareRun(testUpdateAgent(), imagingClaim{Run: "one"})
	b, _ := json.Marshal(map[string]any{"paused": true, "limits": imagingLimits{UploadMiB: 1, CPUPercent: 30, Priority: "background"}})
	r.answered(b, 200, nil, imagingTaken{})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if r.gate(ctx) == nil || !r.background() {
		t.Fatal("pause or priority ignored")
	}
	r.answered([]byte("{\"paused\":false}"), 200, nil, imagingTaken{})
	if r.gate(t.Context()) != nil || r.limits.CPUPercent != 30 {
		t.Fatal("lost limits on resume")
	}
	if r.charge(ctx, 2<<20) == nil || r.nsThrottle.Load() == 0 {
		t.Fatal("missing rate limit")
	}
}
