// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net/http"
	"os"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"
)

// store is the store service of the fake, as the server's ingest handler:
// it checks the token, decodes the payload by its codec and keeps the block.
func (f *runFake) store(w http.ResponseWriter, r *http.Request, id string, body []byte) {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	f.mu.Lock()
	f.inflight[id]++
	f.concurrent++
	f.peak = max(f.peak, f.concurrent)
	f.stores = append(f.stores, token+" "+id)
	valid, hook := token == f.storeToken, f.onStore
	f.mu.Unlock()
	status, reason := 0, ""
	if hook != nil {
		status, reason = hook(id, token)
	}
	if status == 0 && !valid {
		status = http.StatusUnauthorized
	}
	if status == 0 {
		q := r.URL.Query()
		var plain []byte
		var err error
		switch q.Get("codec") {
		case "zstd":
			d, _ := zstd.NewReader(nil)
			plain, err = d.DecodeAll(body, nil)
			d.Close()
		case "gzip":
			var z *gzip.Reader
			if z, err = gzip.NewReader(bytes.NewReader(body)); err == nil {
				plain, err = io.ReadAll(z)
			}
		case "none":
			plain = body
		default:
			err = errors.New("unknown codec")
		}
		if err != nil || q.Get("size") != strconv.Itoa(len(plain)) || blockID(plain) != id {
			status = http.StatusUnprocessableEntity
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.inflight[id]--
	f.concurrent--
	switch {
	case status != 0:
		f.answer(w, status, map[string]string{"reason": reason})
	case f.known[id]:
		f.answer(w, http.StatusOK, map[string]int{"stored": 0})
	default:
		f.known[id] = true
		f.payloads[id] = body
		f.answer(w, http.StatusCreated, map[string]int{"stored": len(body)})
	}
}

// withIngest makes f offer the parallel upload with these settings.
func withIngest(f *runFake, streams, window int) {
	f.ingest = func(n int) map[string]any {
		return map[string]any{"url": f.srv.URL + "/imaging/ingest/x/", "token": fmt.Sprintf("ingest-%d", n),
			"expires": time.Now().Unix() + 600, "streams": streams, "window": window, "lookup": 256}
	}
}

// pipeTransfer is a run transfer on the URL of a real grant.
func (f *runFake) pipeTransfer() *imagingTransfer {
	tr := f.transfer()
	tr.grant.URL = f.srv.URL + "/imaging/transfers/x/"
	tr.retry = time.Millisecond
	tr.run = bareRun(testUpdateAgent(), imagingClaim{Run: "r"})
	return tr
}

func (f *runFake) storeList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.stores)
}

// randomBlocks are n distinct blocks that do not compress.
func randomBlocks(seed byte, n int) [][]byte {
	rng := rand.NewChaCha8([32]byte{seed})
	out := make([][]byte, n)
	for i := range out {
		out[i] = make([]byte, imagingBlock)
		rng.Read(out[i])
	}
	return out
}

// tallyReader counts the bytes read and calls hit once the count reaches at.
type tallyReader struct {
	r   io.Reader
	n   atomic.Int64
	at  int64
	hit func()
}

func (c *tallyReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if c.n.Add(int64(n)) >= c.at && c.hit != nil {
		c.hit()
	}
	return n, err
}

// runEndReader is a source that has no data until the run ends.
type runEndReader struct {
	ctx context.Context
	hit func()
}

func (s runEndReader) Read([]byte) (int, error) {
	s.hit()
	<-s.ctx.Done()
	return 0, context.Cause(s.ctx)
}

func TestPipelineMatchesSerial(t *testing.T) {
	r := randomBlocks(1, 6)
	zero := make([]byte, imagingBlock)
	// distinct, repeated and zero blocks, one the server holds and a short end
	raw := slices.Concat(r[0], r[1], zero, zero, r[2], r[0], r[3], r[4], zero, r[5], r[1], []byte("short tail"))
	for _, method := range []string{"linux-offline-disk-v1", linuxFilesMethod, windowsVSSMethod} {
		run := func(codec, priority string, parallel bool) (*runFake, *imagingTransfer) {
			f := newRunFake(t)
			f.manifest.Native.Method, f.manifest.Codec, f.manifest.Level = method, codec, 6
			f.sparse = method == windowsVSSMethod
			f.known[blockID(r[3])] = true
			if parallel {
				withIngest(f, 4, 8)
			}
			tr := f.pipeTransfer()
			tr.run.claim.RunConfig.Priority = priority
			if err := tr.upload(context.Background(), f.manifest, vssSource{bytes.NewReader(raw)}); err != nil {
				t.Fatalf("%s %s: %v", method, codec, err)
			}
			return f, tr
		}
		serial, str := run("none", "", false)
		want, _ := str.run.body(nil, false)
		for _, codec := range []string{"none", "gzip", "zstd"} {
			priority := map[string]string{"gzip": "background"}[codec]
			f, tr := run(codec, priority, true)
			_, requests, _ := f.snapshot()
			if !reflect.DeepEqual(f.parts, serial.parts) || !reflect.DeepEqual(sealedMap(t, f.seal), sealedMap(t, serial.seal)) {
				t.Fatalf("%s %s: parts %v seal %v, serial parts %v seal %v", method, codec, f.parts, f.seal, serial.parts, serial.seal)
			}
			probes := len(slices.DeleteFunc(slices.Clone(requests), func(s string) bool { return s != "GET /imaging/ingest/x/stats" }))
			if len(f.stores) == 0 || slices.Contains(requests, "PUT /part/") || f.grants != 1 || probes != 1 {
				t.Fatalf("%s %s: stores %v, requests %v", method, codec, f.stores, requests)
			}
			body, _ := tr.run.body(nil, false)
			c, w := body["counters"].(map[string]any), want["counters"].(map[string]any)
			workers := min(4, runtime.GOMAXPROCS(0))
			if priority == "background" {
				workers = min(2, workers)
			}
			if c["blocks_read"] != w["blocks_read"] || c["bytes_read"] != w["bytes_read"] || c["streams"] != 4 || c["workers"] != workers {
				t.Fatalf("%s %s: counters %v, serial %v", method, codec, c, w)
			}
			for _, key := range []string{"ms_read", "ms_pack", "ms_lookup", "ms_upload", "ms_wait", "ms_throttle"} {
				if _, ok := c[key].(int64); !ok {
					t.Fatalf("%s: no %s in %v", method, key, c)
				}
			}
		}
	}
}

func TestPipelineAttachesInOrderAfterUpload(t *testing.T) {
	blocks := randomBlocks(2, 12)
	index := map[string]int{}
	var want []string
	for i, b := range blocks {
		index[blockID(b)] = i
		want = append(want, fmt.Sprintf("%d:%s", i, blockID(b)))
	}
	f := newRunFake(t)
	withIngest(f, 4, 16)
	f.exact, f.strict = true, true
	var mu sync.Mutex
	var done []int
	f.onStore = func(id, _ string) (int, string) {
		if index[id] == 4 {
			time.Sleep(300 * time.Millisecond)
		}
		mu.Lock()
		done = append(done, index[id])
		mu.Unlock()
		return 0, ""
	}
	tr := f.pipeTransfer()
	all := slices.Concat(blocks...)
	if err := tr.upload(context.Background(), f.manifest, bytes.NewReader(all)); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	mu.Lock()
	defer mu.Unlock()
	if !reflect.DeepEqual(f.parts, want) || f.seal["sha256"] != blockID(all) || slices.IsSorted(done) || len(f.stores) != len(blocks) {
		t.Fatalf("parts %v, uploads done in order %v, %d stores", f.parts, done, len(f.stores))
	}
}

func TestPipelineWindowBound(t *testing.T) {
	const window = 4
	blocks := randomBlocks(3, 16)
	f := newRunFake(t)
	withIngest(f, 4, window)
	source := &tallyReader{r: bytes.NewReader(slices.Concat(blocks...))}
	var most int64
	// held: read and not attached; called under the lock
	check := func(where string) {
		held := source.n.Load() - f.offset
		most = max(most, held)
		if held > window*imagingBlock {
			t.Errorf("%s: %d bytes read past the attached offset", where, held)
		}
	}
	f.onParts = func() { check("lookup") }
	f.onStore = func(string, string) (int, string) {
		time.Sleep(50 * time.Millisecond)
		f.mu.Lock()
		check("upload")
		f.mu.Unlock()
		return 0, ""
	}
	tr := f.pipeTransfer()
	if err := tr.upload(context.Background(), f.manifest, source); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	// the reader runs ahead as far as the window and no further
	if most != window*imagingBlock || f.offset != 16*imagingBlock {
		t.Fatalf("held at most %d bytes, offset %d", most, f.offset)
	}
}

func TestPipelineFallsBackToSerial(t *testing.T) {
	data := slices.Concat(randomBlocks(4, 2)...)
	for _, c := range []struct {
		name          string
		setup         func(*runFake, *imagingTransfer)
		probe, logged bool
	}{
		{"404", func(*runFake, *imagingTransfer) {}, true, false},
		{"405", func(f *runFake, _ *imagingTransfer) {
			withIngest(f, 4, 8)
			f.ingestStatus = http.StatusMethodNotAllowed
		}, true, false},
		{"other host", func(f *runFake, _ *imagingTransfer) {
			withIngest(f, 4, 8)
			base := f.ingest
			f.ingest = func(n int) map[string]any {
				a := base(n)
				a["url"] = "https://elsewhere.example/imaging/ingest/x/"
				return a
			}
		}, true, true},
		{"other transfer", func(f *runFake, _ *imagingTransfer) {
			withIngest(f, 4, 8)
			base := f.ingest
			f.ingest = func(n int) map[string]any {
				a := base(n)
				a["url"] = f.srv.URL + "/imaging/ingest/y/"
				return a
			}
		}, true, true},
		{"bad token", func(f *runFake, _ *imagingTransfer) {
			withIngest(f, 4, 8)
			base := f.ingest
			f.ingest = func(n int) map[string]any {
				a := base(n)
				a["token"] = "a.b\r\nX-Injected: 1"
				return a
			}
		}, true, true},
		// the store service does not answer its probe
		{"stats 404", func(f *runFake, _ *imagingTransfer) { withIngest(f, 4, 8); f.statsStatus = http.StatusNotFound }, true, true},
		{"stats 502", func(f *runFake, _ *imagingTransfer) { withIngest(f, 4, 8); f.statsStatus = http.StatusBadGateway }, true, true},
		{"stats dropped", func(f *runFake, _ *imagingTransfer) { withIngest(f, 4, 8); f.statsStatus = -1 }, true, true},
		{"internal", func(f *runFake, tr *imagingTransfer) { withIngest(f, 4, 8); tr.grant.Mode = "internal" }, false, false},
		{"no run", func(f *runFake, tr *imagingTransfer) { withIngest(f, 4, 8); tr.run = nil }, false, false},
	} {
		f := newRunFake(t)
		tr := f.pipeTransfer()
		c.setup(f, tr)
		if err := tr.upload(context.Background(), f.manifest, bytes.NewReader(data)); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		_, requests, _ := f.snapshot()
		if slices.Contains(requests, "POST /ingest/") != c.probe || len(f.storeList()) != 0 || !slices.Contains(requests, "PUT /part/") {
			t.Fatalf("%s: requests %v, stores %v", c.name, requests, f.storeList())
		}
		if tr.run == nil {
			continue
		}
		body, _ := tr.run.body(nil, false)
		counters := body["counters"].(map[string]any)
		logged := slices.ContainsFunc(body["log"].([]string), func(l string) bool { return strings.Contains(l, "runs serially") })
		if _, ok := counters["ms_read"]; ok || logged != c.logged {
			t.Fatalf("%s: counters %v, log %v", c.name, counters, body["log"])
		}
	}
}

func TestPipelineRenewsToken(t *testing.T) {
	old := imagingTokenFloor
	imagingTokenFloor = 0
	t.Cleanup(func() { imagingTokenFloor = old })
	data := slices.Concat(randomBlocks(5, 3)...)
	tokens := func(stores []string) []string {
		var out []string
		for _, s := range stores {
			out = append(out, strings.Fields(s)[0])
		}
		return out
	}
	// a token that ends within two minutes is renewed before the first block
	f := newRunFake(t)
	withIngest(f, 4, 8)
	base := f.ingest
	f.ingest = func(n int) map[string]any {
		a := base(n)
		if n == 1 {
			a["expires"] = time.Now().Unix() + 60
		}
		return a
	}
	if err := f.pipeTransfer().upload(context.Background(), f.manifest, bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	if got := tokens(f.storeList()); f.grants != 2 || len(got) != 3 || slices.ContainsFunc(got, func(s string) bool { return s != "ingest-2" }) {
		t.Fatalf("renewal: %d grants, tokens %v", f.grants, got)
	}
	// a refused token is renewed once
	f = newRunFake(t)
	withIngest(f, 4, 8)
	f.onStore = func(_, token string) (int, string) {
		if token == "ingest-1" {
			return http.StatusUnauthorized, ""
		}
		return 0, ""
	}
	if err := f.pipeTransfer().upload(context.Background(), f.manifest, bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	if got := tokens(f.storeList()); f.grants != 2 || !reflect.DeepEqual(got, []string{"ingest-1", "ingest-2", "ingest-2", "ingest-2"}) {
		t.Fatalf("after a 401: %d grants, tokens %v", f.grants, got)
	}
	// a second 401 in a row ends the run
	f = newRunFake(t)
	withIngest(f, 4, 8)
	f.onStore = func(string, string) (int, string) { return http.StatusUnauthorized, "" }
	err := f.pipeTransfer().upload(context.Background(), f.manifest, bytes.NewReader(data))
	var refused *imagingStatusError
	if !errors.As(err, &refused) || refused.status != http.StatusUnauthorized || f.grants != 2 || len(f.storeList()) != 2 {
		t.Fatalf("two 401: %v, %d grants, stores %v", err, f.grants, f.storeList())
	}
	if final := imagingFinalFor(err, "upload"); final == nil || final.Status != "failed" {
		t.Fatalf("two 401 end as %v", final)
	}
}

func TestPipelineStoreAnswers(t *testing.T) {
	data := randomBlocks(6, 1)[0]
	for _, c := range []struct {
		name    string
		answers []int
		reason  string
		puts    int
		final   string
	}{
		{"5xx", []int{503, 502, 0}, "OTHER_STORE", 3, ""},
		{"422 once", []int{422, 0}, "", 2, ""},
		{"422 twice", []int{422, 422}, "", 2, "failed: The server refused block 0 twice: its data did not match its SHA-256."},
		{"409", []int{409}, "CLOSED", 1, "interrupted: The server closed the upload of this backup."},
		{"507", []int{507}, "NO_SPACE", 1, "failed: The server refused the upload: 507 Waiting for free space on the imaging server."},
		{"507 quota", []int{507}, "QUOTA", 1, "failed: The server refused the upload: 507 The backup storage quota is used up."},
		{"413", []int{413}, "", 1, "failed: The server refused the upload: 413 "},
		// from the store these do not mean the grant is gone: the run gets its final
		{"404", []int{404}, "", 1, "interrupted: The server no longer takes the parallel upload of this backup (answer 404)."},
		{"403", []int{403}, "", 1, "interrupted: The server no longer takes the parallel upload of this backup (answer 403)."},
	} {
		f := newRunFake(t)
		withIngest(f, 4, 8)
		var n atomic.Int32
		f.onStore = func(string, string) (int, string) {
			if k := int(n.Add(1)) - 1; k < len(c.answers) && c.answers[k] != 0 {
				return c.answers[k], c.reason
			}
			return 0, ""
		}
		err := f.pipeTransfer().upload(context.Background(), f.manifest, bytes.NewReader(data))
		got := ""
		if err != nil {
			final := imagingFinalFor(err, "upload")
			got = final.Status + ": " + final.Reason
		}
		if got != c.final || len(f.storeList()) != c.puts || (c.final == "") != (f.seal != nil) {
			t.Fatalf("%s: %q after %d PUTs, seal %v", c.name, got, len(f.storeList()), f.seal)
		}
	}
}

func TestPipelineCancelsEveryStage(t *testing.T) {
	data := slices.Concat(randomBlocks(7, 6)...)
	for _, stage := range []string{"read", "window", "lookup", "upload", "throttle", "token"} {
		t.Run(stage, func(t *testing.T) {
			f := newRunFake(t)
			withIngest(f, 4, 4)
			tr := f.pipeTransfer()
			reached, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			hit := func() { once.Do(func() { close(reached) }) }
			var source io.Reader = bytes.NewReader(data)
			switch stage {
			case "read":
				source = runEndReader{tr.run.ctx, hit}
			case "window":
				source = &tallyReader{r: bytes.NewReader(data), at: 4 * imagingBlock, hit: hit}
				f.onStore = func(string, string) (int, string) { <-release; return 0, "" }
			case "lookup":
				f.onParts = func() { hit(); <-release }
			case "upload":
				f.onStore = func(string, string) (int, string) { hit(); <-release; return 0, "" }
			case "throttle":
				tr.run.claim.RunConfig.Throttle.DefaultKbps = 8
				go func() {
					for tr.run.nsThrottle.Load() == 0 {
						time.Sleep(time.Millisecond)
					}
					hit()
				}()
			case "token":
				old := imagingTokenFloor
				imagingTokenFloor = 0
				t.Cleanup(func() { imagingTokenFloor = old })
				base := f.ingest
				f.ingest = func(n int) map[string]any {
					if n > 1 {
						hit()
						<-release
					}
					a := base(n)
					a["expires"] = time.Now().Unix() + 60
					return a
				}
			}
			before := runtime.NumGoroutine()
			result := make(chan error, 1)
			// the run context, as imagingCapture passes it
			go func() { result <- tr.upload(tr.run.ctx, f.manifest, source) }()
			select {
			case <-reached:
			case <-time.After(10 * time.Second):
				t.Fatal("the stage was not reached")
			}
			time.Sleep(20 * time.Millisecond)
			tr.run.cancel(imagingCancelled)
			var err error
			select {
			case err = <-result:
			case <-time.After(10 * time.Second):
				t.Fatal("the upload did not end")
			}
			close(release)
			if !errors.Is(err, imagingCancelled) || f.seal != nil {
				t.Fatalf("cancelled upload: %v, seal %v", err, f.seal)
			}
			tr.client.CloseIdleConnections()
			f.srv.CloseClientConnections()
			for end := time.Now().Add(5 * time.Second); runtime.NumGoroutine() > before && time.Now().Before(end); {
				time.Sleep(10 * time.Millisecond)
			}
			if n := runtime.NumGoroutine(); n > before {
				buf := make([]byte, 1<<20)
				t.Fatalf("%d goroutines, %d before:\n%s", n, before, buf[:runtime.Stack(buf, true)])
			}
		})
	}
}

func TestPipelineThrottleSharedAcrossStreams(t *testing.T) {
	const rate = 8_000_000
	blocks := randomBlocks(8, 8)
	f := newRunFake(t)
	withIngest(f, 4, 16)
	f.exact = true
	// a slow store keeps the requests of the streams open together
	f.onStore = func(string, string) (int, string) {
		time.Sleep(100 * time.Millisecond)
		return 0, ""
	}
	tr := f.pipeTransfer()
	tr.run.claim.RunConfig.Throttle.DefaultKbps = rate / 125
	start := time.Now()
	if err := tr.upload(context.Background(), f.manifest, bytes.NewReader(slices.Concat(blocks...))); err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	// one second of burst, the rest at the rate of the whole run
	least := time.Duration(float64(len(blocks)*imagingBlock-rate) / rate * float64(time.Second))
	f.mu.Lock()
	defer f.mu.Unlock()
	if took < least || f.peak < 2 || tr.run.nsThrottle.Load() == 0 {
		t.Fatalf("took %v, at least %v; %d requests at once", took, least, f.peak)
	}
}

func TestPipelineThrottleWaitIsNoTimeout(t *testing.T) {
	f := newRunFake(t)
	withIngest(f, 4, 8)
	tr := f.pipeTransfer()
	// the second block waits about a second for its share of 2 MB/s
	tr.run.claim.RunConfig.Throttle.DefaultKbps = 16000
	tr.client = &http.Client{Transport: f.srv.Client().Transport, Timeout: 600 * time.Millisecond}
	start := time.Now()
	if err := tr.upload(context.Background(), f.manifest, bytes.NewReader(slices.Concat(randomBlocks(9, 2)...))); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took < time.Second {
		t.Fatalf("throttled upload took %v", took)
	}
}

func TestPipelineZstdLevel(t *testing.T) {
	text := zstdVectorInputs()[2]
	frames := map[int][]byte{}
	for _, level := range []int{0, 1, 3, 19} {
		f := newRunFake(t)
		withIngest(f, 4, 8)
		f.manifest.Codec, f.manifest.Level = "zstd", level
		if err := f.pipeTransfer().upload(context.Background(), f.manifest, bytes.NewReader(text)); err != nil {
			t.Fatal(err)
		}
		frames[level] = f.payloads[blockID(text)]
	}
	data, err := os.ReadFile("testdata/imaging_zstd_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []struct {
		Frame string `json:"frame_b64"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	// level 3 is the default and sends the frame the server's decoder was
	// tested with; the store decoded every frame
	vector, _ := base64.StdEncoding.DecodeString(vectors[2].Frame)
	if !bytes.Equal(frames[0], frames[3]) || !bytes.Equal(frames[3], vector) || bytes.Equal(frames[1], frames[3]) ||
		bytes.Equal(frames[19], frames[3]) || bytes.Equal(frames[1], frames[19]) {
		t.Fatalf("frame sizes by level: 0 %d, 1 %d, 3 %d, 19 %d", len(frames[0]), len(frames[1]), len(frames[3]), len(frames[19]))
	}
}

// panicSource gives one block and panics on the next read.
type panicSource struct{ n int }

func (s *panicSource) Read(b []byte) (int, error) {
	if s.n++; s.n > 1 {
		panic("source boom")
	}
	return copy(b, bytes.Repeat([]byte{7}, len(b))), nil
}

func TestPipelinePanicFailsRun(t *testing.T) {
	f := newRunFake(t)
	withIngest(f, 2, 4)
	stubImagingProbe(t)
	a := flowAgent(t, f, nil)
	imagingStartCapture = func(context.Context, ImagingCapability) (io.ReadCloser, error) {
		return io.NopCloser(&panicSource{}), nil
	}
	claim := imagingClaim{Run: "run-1"}
	claim.RunConfig.Smart = "off"
	err := a.imagingRunClaim(context.Background(), claim, f.pipeTransfer(), ImagingCapability{Method: "m", Ready: true})
	_, _, patches := f.snapshot()
	status, reason, _ := oneFinal(t, patches)
	const want = "Agent error during the backup: source boom"
	var final *imagingFinal
	if !errors.As(err, &final) || final.Reason != want || status != "failed" || reason != want || f.grants != 1 || f.seal != nil {
		t.Fatalf("panic in the reader: %v, final %s %q, %d grants, seal %v", err, status, reason, f.grants, f.seal)
	}
	// every stage runs through the same helper
	ctx, fail := context.WithCancelCause(context.Background())
	err = (&imagingPipe{t: f.pipeTransfer()}).stage(fail, func() error { panic("stage boom") })
	if !errors.As(err, &final) || final.Status != "failed" || final.Reason != "Agent error during the backup: stage boom" || context.Cause(ctx) != err {
		t.Fatalf("stage panic: %v, cause %v", err, context.Cause(ctx))
	}
}

func TestPipelineRenewalKeepsNetworkPause(t *testing.T) {
	oldPause, oldFloor := imagingPauseEvery, imagingTokenFloor
	imagingPauseEvery, imagingTokenFloor = 20*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { imagingPauseEvery, imagingTokenFloor = oldPause, oldFloor })
	f := newRunFake(t)
	withIngest(f, 2, 4)
	base := f.ingest
	// every token is renewed after the floor, while the store answers 502
	f.ingest = func(n int) map[string]any {
		a := base(n)
		a["expires"] = time.Now().Unix()
		return a
	}
	tr := f.pipeTransfer()
	tr.run.claim.RunConfig.PauseMaxMinutes = 1
	var once sync.Once
	f.onStore = func(string, string) (int, string) {
		tr.run.mu.Lock()
		if !tr.run.netSince.IsZero() {
			// the pause began just short of its limit
			once.Do(func() { tr.run.netSince = tr.run.netSince.Add(300*time.Millisecond - time.Minute) })
		}
		tr.run.mu.Unlock()
		return http.StatusBadGateway, ""
	}
	result := make(chan error, 1)
	go func() {
		result <- tr.upload(tr.run.ctx, f.manifest, bytes.NewReader(slices.Concat(randomBlocks(11, 2)...)))
	}()
	var err error
	select {
	case err = <-result:
	case <-time.After(10 * time.Second):
		tr.run.cancel(imagingCancelled)
		<-result
		body, _ := tr.run.body(nil, false)
		t.Fatalf("the pause limit did not end the run: %v", body["log"])
	}
	body, _ := tr.run.body(nil, false)
	var lost, back int
	for _, line := range body["log"].([]string) {
		lost += strings.Count(line, "The network was lost")
		back += strings.Count(line, "The network is back")
	}
	f.mu.Lock()
	grants := f.grants
	f.mu.Unlock()
	var final *imagingFinal
	if !errors.As(err, &final) || final.Status != "interrupted" || final.Reason != "Paused longer than 1 minutes." || lost != 1 || back != 0 || grants < 3 {
		t.Fatalf("%v after %d grants, log %v", err, grants, body["log"])
	}
}

// slowThird is a source whose third read takes 400 ms.
type slowThird struct {
	r io.Reader
	n int
}

func (s *slowThird) Read(b []byte) (int, error) {
	if s.n++; s.n == 3 {
		time.Sleep(400 * time.Millisecond)
	}
	return s.r.Read(b)
}

func TestPipelineFailureEndsBatteryPause(t *testing.T) {
	data := slices.Concat(randomBlocks(12, 6)...)
	// the reader picks the free slot or the cancel at random: repeated
	for range 5 {
		f := newRunFake(t)
		withIngest(f, 2, 8)
		tr := f.pipeTransfer()
		f.onStore = func(string, string) (int, string) {
			time.Sleep(100 * time.Millisecond)
			// the run pauses on battery while the store closes the upload
			tr.run.mu.Lock()
			tr.run.batterySince = time.Now()
			tr.run.mu.Unlock()
			return http.StatusConflict, "CLOSED"
		}
		result := make(chan error, 1)
		go func() { result <- tr.upload(tr.run.ctx, f.manifest, &slowThird{r: bytes.NewReader(data)}) }()
		select {
		case err := <-result:
			var final *imagingFinal
			if !errors.As(err, &final) || final.Status != "interrupted" {
				t.Fatalf("409 during a battery pause: %v", err)
			}
		case <-time.After(4 * time.Second):
			tr.run.cancel(imagingCancelled)
			<-result
			t.Fatal("the battery pause held the upload after the store closed it")
		}
	}
}

func TestPipelinePutDeadline(t *testing.T) {
	f := newRunFake(t)
	withIngest(f, 4, 8)
	var n atomic.Int32
	f.onStore = func(string, string) (int, string) {
		// past the limit of the client and within four times of it; the
		// first PUT takes longer still and is sent again
		delay := 500 * time.Millisecond
		if n.Add(1) == 1 {
			delay = 1500 * time.Millisecond
		}
		time.Sleep(delay)
		return 0, ""
	}
	tr := f.pipeTransfer()
	tr.client = &http.Client{Transport: f.srv.Client().Transport, Timeout: 300 * time.Millisecond}
	blocks := randomBlocks(13, 2)
	if err := tr.upload(context.Background(), f.manifest, bytes.NewReader(slices.Concat(blocks...))); err != nil {
		t.Fatal(err)
	}
	ids := func(stores []string) []string {
		var out []string
		for _, s := range stores {
			out = append(out, strings.Fields(s)[1])
		}
		return out
	}
	if got, want := ids(f.storeList()), []string{blockID(blocks[0]), blockID(blocks[0]), blockID(blocks[1])}; !reflect.DeepEqual(got, want) {
		t.Fatalf("PUTs %v, want %v", got, want)
	}
}

func TestPipelineUploadsUnknownBlocks(t *testing.T) {
	r := randomBlocks(14, 10)
	data := slices.Concat(r...)
	// the server holds every second block
	held := []int{1, 3, 5, 7, 9}
	run := func(parallel, exact bool) *runFake {
		f := newRunFake(t)
		f.exact, f.strict = exact, true
		// uploads that overlap show that the blocks went together
		f.onStore = func(string, string) (int, string) { time.Sleep(50 * time.Millisecond); return 0, "" }
		for _, i := range held {
			f.known[blockID(r[i])] = true
		}
		if parallel {
			withIngest(f, 4, 16)
		}
		if err := f.pipeTransfer().upload(context.Background(), f.manifest, bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		return f
	}
	serial := run(false, false)
	// a server that names the unknown blocks, and an older one without the key
	for _, exact := range []bool{true, false} {
		f := run(true, exact)
		f.mu.Lock()
		if !reflect.DeepEqual(f.parts, serial.parts) || !reflect.DeepEqual(sealedMap(t, f.seal), sealedMap(t, serial.seal)) {
			t.Fatalf("exact %v: parts %v seal %v, serial parts %v seal %v", exact, f.parts, f.seal, serial.parts, serial.seal)
		}
		sent := map[string]int{}
		for _, s := range f.stores {
			sent[strings.Fields(s)[1]]++
		}
		peak := f.peak
		f.mu.Unlock()
		if exact && peak < 2 {
			t.Fatalf("the unknown blocks went one by one")
		}
		// exactly the unknown blocks, each once: nothing is sent ahead
		for i, b := range r {
			if want := map[bool]int{false: 1}[slices.Contains(held, i)]; sent[blockID(b)] != want {
				t.Fatalf("block %d sent %d times, want %d", i, sent[blockID(b)], want)
			}
		}
	}
}

func TestImagingRefusalDetail(t *testing.T) {
	f := newRunFake(t)
	tr := f.transfer()
	for body, want := range map[string]string{
		// a detail of the server stays the text, also next to a reason code
		`{"detail": "Full.", "reason": "QUOTA"}`: "Full.",
		`["First.", "Second."]`:                  "First.",
		`{"step": ["Not a valid choice."]}`:      "",
		// the store service answers with a code only
		`{"reason": "QUOTA"}`:  "The backup storage quota is used up.",
		`{"reason": "CLOSED"}`: "CLOSED",
	} {
		f.mu.Lock()
		f.progress = func(map[string]any) (int, string) { return http.StatusInsufficientStorage, body }
		f.mu.Unlock()
		_, _, err := tr.request(context.Background(), http.MethodPatch, "progress/", []byte("{}"), "application/json")
		var refused *imagingStatusError
		if !errors.As(err, &refused) || refused.detail != want {
			t.Errorf("%s: %v, want %q", body, err, want)
		}
	}
}

func TestImagingIngestURL(t *testing.T) {
	transfer := "https://rmm.example/imaging/transfers/7d0c/"
	for raw, ok := range map[string]bool{
		"https://rmm.example/imaging/ingest/7d0c/":        true,
		"https://RMM.example/imaging/ingest/7d0c/":        true,
		"http://rmm.example/imaging/ingest/7d0c/":         false,
		"https://rmm.example:8443/imaging/ingest/7d0c/":   false,
		"https://nas.example/imaging/ingest/7d0c/":        false,
		"https://rmm.example/imaging/ingest/other/":       false,
		"https://rmm.example/imaging/ingest/7d0c/?a=1":    false,
		"https://rmm.example/imaging/ingest/7d0c/#x":      false,
		"https://u:p@rmm.example/imaging/ingest/7d0c/":    false,
		"https://rmm.example/imaging/ingest/7d0c%2F/":     false,
		"https://rmm.example/imaging/ingest/7d0c/block/":  false,
		"https://rmm.example/imaging/ingest/7d0c":         false,
		"//rmm.example/imaging/ingest/7d0c/":              false,
		"https://rmm.example/imaging/../ingest/7d0c/":     false,
		"https://rmm.example/imaging/transfers/7d0c/x/..": false,
	} {
		if imagingIngestURL(raw, transfer) != ok {
			t.Errorf("%s: want %v", raw, ok)
		}
	}
	if imagingIngestURL("https://rmm.example/imaging/ingest//", "https://rmm.example/") {
		t.Error("accepted a store URL for a transfer URL without an id")
	}
}

// Compare the committed map independently of the measured worker timings.
func sealedMap(t *testing.T, seal map[string]any) map[string]any {
	t.Helper()
	c, ok := seal["counters"].(map[string]any)
	if !ok {
		t.Fatalf("missing seal counters: %v", seal)
	}
	for _, key := range []string{"snapshot_ms", "read_ms", "hash_dedup_ms", "compress_ms", "encrypt_ms", "net_transfer_ms"} {
		if v, ok := c[key].(float64); !ok || v < 0 || (key == "encrypt_ms" && v != 0) {
			t.Fatalf("invalid %s in %v", key, c)
		}
	}
	out := maps.Clone(seal)
	delete(out, "counters")
	return out
}
