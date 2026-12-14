// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
)

// imagingIngest is the answer of POST ingest/: the parallel upload of a
// capture to the store service of the RMM.
type imagingIngest struct {
	URL     string `json:"url"`
	Token   string `json:"token"`
	Expires int64  `json:"expires"`
	Streams int    `json:"streams"`
	Window  int    `json:"window"`
	Lookup  int    `json:"lookup"`
}

// imagingIngestReasons word the reason codes of the store service.
var imagingIngestReasons = map[string]string{
	"NO_SPACE": "Waiting for free space on the imaging server.",
	"QUOTA":    "The backup storage quota is used up.",
}

// imagingTokenFloor is the least time a token serves before it is renewed
// ahead of its end; a clock far off would otherwise renew it for every block.
var imagingTokenFloor = time.Minute

// ingest offers the parallel upload. nil keeps the serial path: servers
// without it, internal mode and grants without a run.
func (t *imagingTransfer) ingest(ctx context.Context) *imagingIngest {
	if t.run == nil || t.grant.Mode != "internet" {
		return nil
	}
	in, err := t.ingestGrant(ctx, false)
	if err == nil {
		// the store service answers once before the first block, or the run stays serial
		if _, _, err = t.do(ctx, t.client, http.MethodGet, in.URL+"stats", in.Token, "stats", nil, ""); err == nil {
			return &in
		}
	}
	var refused *imagingStatusError
	if !errors.As(err, &refused) || refused.path != "ingest/" || refused.status != http.StatusNotFound && refused.status != http.StatusMethodNotAllowed {
		t.run.logf("The parallel upload is not available, the upload runs serially: %s", sdioCut(err.Error(), 200))
	}
	return nil
}

// ingestGrant asks for an upload token; a renewal retries like every other
// request of the run.
func (t *imagingTransfer) ingestGrant(ctx context.Context, retry bool) (imagingIngest, error) {
	var in imagingIngest
	grant := func() ([]byte, int, error) { return t.request(ctx, http.MethodPost, "ingest/", nil, "") }
	call := grant
	if retry {
		call = func() ([]byte, int, error) { return t.retrying(ctx, false, grant) }
	}
	data, _, err := call()
	if err != nil {
		return in, err
	}
	if err = json.Unmarshal(data, &in); err != nil {
		return in, err
	}
	// a compact JWS, which goes into a header
	jws := func(c rune) bool {
		return !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '_' || c == '.')
	}
	if in.Token == "" || len(in.Token) > 4096 || strings.ContainsFunc(in.Token, jws) || in.Expires <= 0 || !imagingIngestURL(in.URL, t.grant.URL) {
		return in, errors.New("invalid ingest answer")
	}
	return in, nil
}

// imagingIngestURL: the store service of a transfer is on its origin, so it
// gets the same transport, pins and client certificate.
func imagingIngestURL(raw, transfer string) bool {
	u, err := url.Parse(raw)
	tu, terr := url.Parse(transfer)
	if err != nil || terr != nil {
		return false
	}
	id, ok := strings.CutPrefix(tu.Path, "/imaging/transfers/")
	return ok && id != "" && u.Scheme == tu.Scheme && strings.EqualFold(u.Host, tu.Host) && u.User == nil && u.RawQuery == "" &&
		!u.ForceQuery && u.Fragment == "" && u.RawPath == "" && u.Path == "/imaging/ingest/"+id
}

// imagingTokens holds the upload token of a run; one renewal serves every stream.
type imagingTokens struct {
	t       *imagingTransfer
	mu      sync.Mutex
	token   string
	renewAt time.Time
}

func (k *imagingTokens) set(in imagingIngest) {
	left := time.Duration(in.Expires*1000-k.t.run.a.serverNowMs()) * time.Millisecond
	k.token, k.renewAt = in.Token, time.Now().Add(max(left-2*time.Minute, imagingTokenFloor))
}

// bearer gives the token for the next request. stale is a token the store
// refused; it is renewed unless another stream did that already.
func (k *imagingTokens) bearer(ctx context.Context, stale string) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.token == stale || !time.Now().Before(k.renewAt) {
		in, err := k.t.ingestGrant(ctx, true)
		var refused *imagingStatusError
		if errors.As(err, &refused) && (refused.status == http.StatusNotFound || refused.status == http.StatusMethodNotAllowed) {
			// the next run takes the serial path
			return "", &imagingFinal{"interrupted", "The server no longer offers the parallel upload."}
		}
		if err != nil {
			return "", err
		}
		k.set(in)
	}
	return k.token, nil
}

// imagingPacker compresses blocks with the codec of the point; one per worker.
type imagingPacker struct {
	z  *zstd.Encoder
	gz *gzip.Writer
}

func newImagingPacker(m imagingManifest) (*imagingPacker, error) {
	k := &imagingPacker{}
	var err error
	switch m.Codec {
	case "zstd":
		level := m.Level
		if level <= 0 {
			level = 3
		}
		k.z, err = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(min(level, 19))), zstd.WithEncoderConcurrency(1), zstd.WithWindowSize(2<<20))
	case "gzip":
		k.gz, err = gzip.NewWriterLevel(io.Discard, m.Level)
	case "none":
	default:
		err = errors.New("unsupported imaging compression")
	}
	return k, err
}

// pack gives the payload of raw; a compressed one reuses and keeps the
// buffer of the slot.
func (k *imagingPacker) pack(s *imagingSlot, raw []byte) ([]byte, error) {
	switch {
	case k.z != nil:
		s.comp = k.z.EncodeAll(raw, s.comp[:0])
	case k.gz != nil:
		b := bytes.NewBuffer(s.comp[:0])
		k.gz.Reset(b)
		if _, err := k.gz.Write(raw); err != nil {
			return nil, err
		}
		if err := k.gz.Close(); err != nil {
			return nil, err
		}
		s.comp = b.Bytes()
	default:
		return raw, nil
	}
	return s.comp, nil
}

func (k *imagingPacker) close() {
	if k.z != nil {
		k.z.Close()
	}
}

// imagingSlot holds one block of the window and its payload.
type imagingSlot struct{ raw, comp []byte }

const (
	pieceFresh int8 = iota
	pieceSent
	pieceStored
)

// imagingPiece is one stored block on its way from the reader to its part.
type imagingPiece struct {
	imagingPart
	// order among the blocks that are not skipped
	seq     int
	slot    *imagingSlot
	payload []byte
	state   int8
	// sent before a lookup named it missing
	spec bool
	// the last upload stored new data
	created bool
	resent  int
}

type imagingPipe struct {
	t                                *imagingTransfer
	m                                imagingManifest
	url                              string
	tokens                           imagingTokens
	streams, workers, window, lookup int
	free                             chan *imagingSlot
	upq                              chan *imagingPiece
	// the PUTs: a client without its own limit and the deadline of one request
	client  *http.Client
	timeout time.Duration
	// blocks in stream order that are not attached yet
	pend []*imagingPiece
	// blocks found new in a row; half of it is sent ahead of a lookup
	streak int
	// the server names every block of a lookup it lacks, so nothing is sent ahead
	exact bool
}

// stage runs one stage of the pipeline. Its error or panic ends the others;
// a panic fails the run as in imagingRunClaim, and the agent lives on.
func (p *imagingPipe) stage(fail context.CancelCauseFunc, run func() error) (err error) {
	defer func() {
		if v := recover(); v != nil {
			p.t.run.a.Logger.Errorf("imaging run: recovered from panic: %v\n%s", v, debug.Stack())
			err = &imagingFinal{"failed", fmt.Sprintf("Agent error during the backup: %v", v)}
		}
		if err != nil {
			fail(err)
		}
	}()
	return run()
}

// pipeline uploads the stream with one reader, workers that hash and
// compress, in-order lookups through parts/ and parallel streams to the
// store service. A block is attached only after its upload was answered
// with 2xx. It adds to sum and seal as the serial loop does and gives the
// stream length.
func (t *imagingTransfer) pipeline(ctx context.Context, m imagingManifest, source io.Reader, in imagingIngest, sum hash.Hash, seal *imagingSealV2) (int64, error) {
	r := t.run
	p := &imagingPipe{t: t, m: m, url: in.URL, streams: min(max(in.Streams, 1), 16), window: min(max(in.Window, 4), 256),
		lookup: min(max(in.Lookup, 16), 512), workers: min(4, runtime.GOMAXPROCS(0))}
	if r.claim.RunConfig.Priority == "background" {
		p.workers = min(p.workers, 2)
	}
	p.tokens.t = t
	p.tokens.set(in)
	// the streams share the uplink, so a PUT gets the request timeout once per
	// stream; the limit of the client would cut it short
	client := *t.client
	client.Timeout, p.client, p.timeout = 0, &client, t.client.Timeout*time.Duration(p.streams)
	packers := make([]*imagingPacker, p.workers)
	for i := range packers {
		k, err := newImagingPacker(m)
		if err != nil {
			for _, k := range packers[:i] {
				k.close()
			}
			return 0, err
		}
		packers[i] = k
	}
	r.mu.Lock()
	r.streams, r.workers = p.streams, p.workers
	r.mu.Unlock()
	r.logf("Parallel upload with %d streams, %d workers and a window of %d blocks.", p.streams, p.workers, p.window)

	pctx, fail := context.WithCancelCause(ctx)
	defer fail(nil)
	// the window is the bound of the memory: a slot is free again once its block is attached
	p.free = make(chan *imagingSlot, p.window)
	for range p.window {
		p.free <- &imagingSlot{}
	}
	jobs := make(chan *imagingPiece, p.window)
	packed := make(chan *imagingPiece, p.window)
	p.upq = make(chan *imagingPiece, p.window)
	results := make(chan *imagingPiece, p.window)
	var size int64
	var wg, packing sync.WaitGroup
	wg.Go(func() {
		p.stage(fail, func() error {
			defer close(jobs)
			return p.read(pctx, source, jobs, sum, &size)
		})
	})
	for _, k := range packers {
		packing.Add(1)
		wg.Go(func() {
			defer packing.Done()
			defer k.close()
			p.stage(fail, func() error {
				for pc := range jobs {
					// the reader closes jobs once it sees the cancel
					if pctx.Err() != nil {
						continue
					}
					start := time.Now()
					pc.sum = sha256.Sum256(pc.raw)
					payload, err := k.pack(pc.slot, pc.raw)
					r.nsPack.Add(int64(time.Since(start)))
					if err != nil {
						fail(err)
						continue
					}
					pc.payload = payload
					packed <- pc
				}
				return nil
			})
		})
	}
	wg.Go(func() {
		packing.Wait()
		close(packed)
	})
	for range p.streams {
		wg.Go(func() {
			p.stage(fail, func() error {
				for pc := range p.upq {
					if err := p.put(pctx, pc); err != nil {
						return err
					}
					results <- pc
				}
				return nil
			})
		})
	}
	err := p.stage(fail, func() error { return p.attach(pctx, packed, results, sum, seal) })
	close(p.upq)
	wg.Wait()
	if err != nil {
		// the first cause: a failed stage, the cancel or the end of the run
		return 0, context.Cause(pctx)
	}
	return size, nil
}

// read fills free slots with the blocks of the stream in order. A sparse
// method keeps no zero block, which leaves its slot to the next block.
func (p *imagingPipe) read(ctx context.Context, source io.Reader, jobs chan<- *imagingPiece, sum hash.Hash, size *int64) error {
	r, sparse := p.t.run, imagingSparse(p.m.Native.Method)
	// the seal of these covers the stream itself, the others the block ids
	stream := !sparse && p.m.Native.Method != linuxFilesMethod
	for index, seq := 0, 0; ; seq++ {
		var s *imagingSlot
		start := time.Now()
		select {
		case s = <-p.free:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
		r.nsWait.Add(int64(time.Since(start)))
		if s.raw == nil {
			s.raw = make([]byte, imagingBlock)
		}
		for {
			if err := r.gate(ctx); err != nil {
				return err
			}
			start = time.Now()
			n, err := io.ReadFull(source, s.raw)
			r.nsRead.Add(int64(time.Since(start)))
			if err == io.EOF {
				return nil
			}
			if err != nil && err != io.ErrUnexpectedEOF {
				return err
			}
			raw := s.raw[:n]
			*size += int64(n)
			index++
			r.read(n)
			if sparse && bytes.Equal(raw, imagingZero[:n]) {
				continue
			}
			if stream {
				start = time.Now()
				sum.Write(raw)
				r.nsPack.Add(int64(time.Since(start)))
			}
			// at most window pieces exist, so this never blocks
			jobs <- &imagingPiece{imagingPart: imagingPart{i: index - 1, raw: raw, end: *size}, seq: seq, slot: s}
			break
		}
	}
}

// attach puts the packed blocks back in stream order, looks them up and
// uploads the missing ones, until every block is attached.
func (p *imagingPipe) attach(ctx context.Context, packed <-chan *imagingPiece, results <-chan *imagingPiece, sum hash.Hash, seal *imagingSealV2) error {
	sparse, files := imagingSparse(p.m.Native.Method), p.m.Native.Method == linuxFilesMethod
	ahead := map[int]*imagingPiece{}
	next := 0
	take := func(pc *imagingPiece, ok bool) {
		if !ok {
			packed = nil
			return
		}
		ahead[pc.seq] = pc
		for pc, ok := ahead[next]; ok; pc, ok = ahead[next] {
			delete(ahead, next)
			next++
			switch {
			case sparse:
				seal.add(pc.i, pc.sum)
			case files:
				sum.Write(pc.sum[:])
			}
			p.pend = append(p.pend, pc)
		}
	}
	landed := func(pc *imagingPiece) {
		pc.state = pieceStored
		if pc.created {
			p.streak++
		} else {
			p.streak = 0
		}
	}
	for {
		for drained := false; !drained; {
			select {
			case pc, ok := <-packed:
				take(pc, ok)
			case pc := <-results:
				landed(pc)
			default:
				drained = true
			}
		}
		if packed == nil && len(ahead) == 0 && len(p.pend) == 0 {
			// a stage that failed left its block out
			return context.Cause(ctx)
		}
		if len(p.pend) > 0 && p.pend[0].state != pieceSent {
			if err := p.lookupFront(ctx); err != nil {
				return err
			}
			continue
		}
		p.speculate()
		select {
		case pc, ok := <-packed:
			take(pc, ok)
		case pc := <-results:
			landed(pc)
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
}

// speculate sends blocks ahead of their lookup while the data is new: a
// lookup of an older server names only the first missing block of a batch.
func (p *imagingPipe) speculate() {
	if p.exact {
		return
	}
	ahead := 0
	for _, pc := range p.pend {
		if pc.spec && pc.state != pieceFresh {
			ahead++
		}
	}
	for _, pc := range p.pend {
		if ahead >= p.streak/2 {
			return
		}
		if pc.state == pieceFresh {
			pc.state, pc.spec = pieceSent, true
			p.upq <- pc
			ahead++
		}
	}
}

// lookupFront sends the pending blocks before the first one in flight with
// parts/. The server attaches the known ones in order and names the first
// it lacks, which goes to the streams; a current server also names in
// unknown every block of the batch it lacks, and all of these go.
func (p *imagingPipe) lookupFront(ctx context.Context) error {
	r := p.t.run
	n := 0
	for n < len(p.pend) && n < p.lookup && p.pend[n].state != pieceSent {
		n++
	}
	batch := p.pend[:n]
	entries := make([]map[string]any, n)
	for k, pc := range batch {
		entries[k] = map[string]any{"i": pc.i, "size": len(pc.raw), "id": hex.EncodeToString(pc.sum[:])}
	}
	body, _ := json.Marshal(map[string]any{"parts": entries})
	if err := r.charge(ctx, len(body)); err != nil {
		return err
	}
	start := time.Now()
	data, status, err := p.t.requestRetry(ctx, "POST", "parts/", body, "application/json")
	r.nsLookup.Add(int64(time.Since(start)))
	r.uploaded(0, len(body))
	var answer struct {
		Missing []int  `json:"missing"`
		Offset  int64  `json:"offset"`
		Unknown *[]int `json:"unknown"`
	}
	if status == http.StatusConflict {
		// the server is further on within this batch: a lost answer
		k := 0
		if json.Unmarshal(data, &answer) == nil {
			k = slices.IndexFunc(batch, func(pc *imagingPiece) bool { return pc.end == answer.Offset }) + 1
		}
		if k == 0 {
			return err
		}
		p.attached(k)
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, &answer); err != nil {
		return err
	}
	p.exact = p.exact || answer.Unknown != nil
	k := n
	if len(answer.Missing) > 0 {
		// a sparse batch has gaps between its indices
		if k = slices.IndexFunc(batch, func(pc *imagingPiece) bool { return pc.i == answer.Missing[0] }); k < 0 {
			return errors.New("the server named a block outside the batch")
		}
	}
	if k > 0 && answer.Offset != batch[k-1].end {
		return fmt.Errorf("the server attached the batch to offset %d instead of %d", answer.Offset, batch[k-1].end)
	}
	p.attached(k)
	// the first missing block goes in any case, so a lookup always moves on
	for j, pc := range batch[k:] {
		if j > 0 && (answer.Unknown == nil || !slices.Contains(*answer.Unknown, pc.i)) {
			continue
		}
		if pc.state == pieceStored {
			// the server found the stored block broken and dropped it
			if pc.resent++; pc.resent > 2 {
				return fmt.Errorf("the server did not keep block %d after its upload", pc.i)
			}
		}
		pc.state, pc.spec = pieceSent, false
		p.upq <- pc
	}
	return nil
}

// attached drops the first k pending blocks and frees their slots.
func (p *imagingPipe) attached(k int) {
	for _, pc := range p.pend[:k] {
		if pc.state == pieceFresh {
			// known to the server already
			p.streak = 0
		}
		p.free <- pc.slot
	}
	p.pend = p.pend[k:]
}

// put sends one block to the store service. A 401 renews the token once, a
// 422 sends the block once more; the existing retries and the network pause
// cover the rest.
func (p *imagingPipe) put(ctx context.Context, pc *imagingPiece) error {
	r := p.t.run
	target := fmt.Sprintf("%sblock/%x?size=%d&codec=%s", p.url, pc.sum, len(pc.raw), p.m.Codec)
	stale, rejected := "", false
	for {
		if err := r.gate(ctx); err != nil {
			return err
		}
		if err := r.charge(ctx, len(pc.payload)); err != nil {
			return err
		}
		start := time.Now()
		used := ""
		_, status, err := p.t.retrying(ctx, true, func() ([]byte, int, error) {
			token, err := p.tokens.bearer(ctx, stale)
			if err != nil {
				// the token request had its own retries
				return nil, -1, err
			}
			used = token
			rctx := ctx
			if p.timeout > 0 {
				var cancel context.CancelFunc
				rctx, cancel = context.WithTimeout(ctx, p.timeout)
				defer cancel()
			}
			return p.t.do(rctx, p.client, http.MethodPut, target, token, "block/", pc.payload, "application/octet-stream")
		})
		r.nsUpload.Add(int64(time.Since(start)))
		switch {
		case err == nil:
			pc.created = status == http.StatusCreated
			raw := 0
			if pc.created {
				raw = len(pc.raw)
			}
			r.uploaded(raw, len(pc.payload))
			return nil
		case status == http.StatusUnauthorized && stale == "":
			stale = used
		case status == http.StatusUnprocessableEntity && !rejected:
			rejected = true
		case status == http.StatusUnprocessableEntity:
			return &imagingFinal{"failed", fmt.Sprintf("The server refused block %d twice: its data did not match its SHA-256.", pc.i)}
		case status == http.StatusConflict:
			return &imagingFinal{"interrupted", "The server closed the upload of this backup."}
		case status == http.StatusNotFound || status == http.StatusForbidden:
			// from the store, not the grant: the run still gets its final
			return &imagingFinal{"interrupted", fmt.Sprintf("The server no longer takes the parallel upload of this backup (answer %d).", status)}
		default:
			return err
		}
	}
}
