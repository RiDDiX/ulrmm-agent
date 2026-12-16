// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v3/disk"
)

// Only a sealed claim can supply these two domain keys.
type imagingStorage struct{ Domain, Key, Dedup, DEK string }
type imagingLimits struct {
	Throttle   *imagingThrottle
	UploadMiB  int    `json:"upload_mib"`
	CPUPercent int    `json:"cpu_percent"`
	Priority   string `json:"priority"`
}
type imagingCipher struct {
	header [44]byte
	dedup  [32]byte
	cipher.AEAD
}

func (s *imagingStorage) cipher(codec string) (*imagingCipher, error) {
	c := new(imagingCipher)
	copy(c.header[:], "ULBK\x02\x01\x00\x01")
	switch codec {
	case "none":
	case "gzip":
		c.header[6] = 1
	case "zstd":
		c.header[6] = 2
	default:
		return nil, errors.New("unknown backup codec")
	}
	var dek [32]byte
	defer clear(dek[:])
	for _, field := range []struct {
		dst   []byte
		value string
	}{
		{c.header[8:24], s.Domain}, {c.header[24:40], s.Key}, {c.dedup[:], s.Dedup}, {dek[:], s.DEK},
	} {
		if len(field.value) != len(field.dst)*2 {
			return nil, errors.New("invalid storage v2 claim")
		}
		if _, err := hex.Decode(field.dst, []byte(field.value)); err != nil {
			return nil, errors.New("invalid storage v2 claim")
		}
	}
	block, err := aes.NewCipher(dek[:])
	if err != nil {
		return nil, err
	}
	c.AEAD, err = cipher.NewGCM(block)
	return c, err
}

func (c *imagingCipher) encrypt(p imagingPart, encoded []byte) []byte {
	var aad [88]byte
	copy(aad[:], c.header[:])
	binary.BigEndian.PutUint32(aad[40:44], uint32(len(p.raw)))
	rand.Read(aad[44:56])
	copy(aad[56:], p.sum[:])
	return c.Seal(aad[:56:56], aad[44:56], encoded, aad[:])
}

// Keep only the uncommitted window. A final authenticated map permits a
// restart without reopening a live snapshot, including a lost seal reply.
type pendingChunk struct {
	Index, Size int
	ID          string
	Start       int64
	Length      int
}

func (p pendingChunk) end() int64 { return int64(p.Index)*imagingBlock + int64(p.Size) }

type pendingMap struct {
	Metrics                                         captureMetrics
	Skipped                                         int64
	Base                                            int64
	Peak                                            int64
	Chunks                                          []pendingChunk
	Fields                                          map[string]any
	Size                                            int64
	Digest                                          string
	Snapshot, Read, Hash, Compress, Encrypt, Lookup int64
}

func (a *Agent) backupSpool() string {
	root := a.ProgramDir
	if !filepath.IsAbs(root) {
		root = nixAgentDir
	}
	return filepath.Join(root, "backup-pending")
}

func (a *Agent) pendingBackup() string {
	b, err := os.ReadFile(filepath.Join(a.backupSpool(), "image"))
	if err != nil || len(b) != 36 {
		return ""
	}
	return string(b)
}

// Sleep in proportion to measured hash/encode time. This worker is serial,
// so the configured percentage is a share of one core.
func (r *imagingRun) cpuWait(ctx context.Context, start time.Time) error {
	r.mu.Lock()
	percent := r.limits.CPUPercent
	r.mu.Unlock()
	if percent <= 0 || percent >= 100 {
		return nil
	}
	wait := time.Since(start) * time.Duration(100-percent) / time.Duration(percent)
	r.nsThrottle.Add(int64(wait))
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-time.After(wait):
		return nil
	}
}

// Source children set their process priority on startup. Re-evaluate the
// worker priority on each batch, including changes made during a transfer.
var imagingBackgroundIO func() (func(), error)

func (r *imagingRun) ioPriority() func() {
	if imagingBackgroundIO != nil && r.background() {
		release, err := imagingBackgroundIO()
		if err == nil {
			return release
		}
		r.logf("Unable to set background I/O priority: %v", err)
	}
	return func() {}
}

func (r *imagingRun) background() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.limits.Priority == "background" || r.limits.Priority == "" && r.claim.RunConfig.Priority == "background"
}

func (t *imagingTransfer) postMap(ctx context.Context, path string, fields map[string]any) ([]byte, int, error) {
	b, err := json.Marshal(fields)
	if err != nil {
		return nil, 0, err
	}
	if err = t.run.gate(ctx); err != nil {
		return nil, 0, err
	}
	if err = t.run.charge(ctx, len(b)); err != nil {
		return nil, 0, err
	}
	data, status, err := t.requestRetry(ctx, "POST", path, b, "application/json")
	t.run.uploaded(0, len(b))
	return data, status, err
}

// Account for the cursor, its atomic replacement, marker and filesystem
// rounding in every window, including windows evicted before the final map.
const cacheMetadataAllowance = 64 << 10

// Keep a reserve on the system partition even when the configured budget
// exceeds its available space. Re-evaluate it at each reader boundary.
func cacheRoom(dir string, capacity, used int64) (int64, error) {
	stats, err := disk.Usage(dir)
	if err != nil {
		return 0, fmt.Errorf("query backup cache free space: %w", err)
	}
	return cacheBudget(capacity, used, stats.Free), nil
}
func cacheBudget(capacity, used int64, free uint64) int64 {
	const floor = 128 << 20
	if free <= floor {
		return used
	}
	if free-floor < uint64(capacity-used) {
		return used + int64(free-floor)
	}
	return capacity
}

func (t *imagingTransfer) freeze(ctx context.Context, m imagingManifest, source io.Reader, c *imagingCipher, f *os.File, plan *pendingMap, pipe *imagingPipe, capacity int64) error {
	r := t.run
	packer, err := newImagingPacker(m)
	if err != nil {
		return err
	}
	defer packer.close()
	sparse := imagingSparse(m.Native.Method)
	var seal imagingSealV2
	sum := sha256.New()
	seen := map[[32]byte]bool{}
	var slot imagingSlot
	var pos int64
	var buffers [imagingPartsWindow][]byte
	release := func() {}
	defer func() { release() }()
	// Include the encrypted map, marker, cursor, replacement files and
	// filesystem rounding in the budget. Bound in-memory IDs even on all hits.
	const reserve = 1 << 20
	const maxEntry = imagingBlock + 65536
	for index, eof := 0, false; !eof; {
		budget, err := cacheRoom(filepath.Dir(f.Name()), capacity, pos)
		if err != nil {
			return err
		}
		width := min(imagingPartsWindow, int((budget-reserve)/maxEntry))
		if width < 1 {
			return errors.New("insufficient free disk space for the encrypted backup cache")
		}
		if len(plan.Chunks) >= 1024 || pos+int64(width)*maxEntry > budget-reserve {
			if err := f.Sync(); err != nil {
				return err
			}
			var err error
			plan.Base, err = pipe.drain(ctx, f, plan.Chunks, plan.Base, plan.Base)
			if err != nil {
				return err
			}
			if err = f.Truncate(0); err != nil {
				return err
			}
			if _, err = f.Seek(0, 0); err != nil {
				return err
			}
			pos = 0
			clear(seen)
			plan.Chunks = plan.Chunks[:0]
			continue
		}
		release()
		release = r.ioPriority()
		var batch []imagingPart
		var ids []map[string]string
		for len(batch) < width {
			if err := r.gate(ctx); err != nil {
				return err
			}
			buf := &buffers[len(batch)]
			if *buf == nil {
				*buf = make([]byte, imagingBlock)
			}
			start := time.Now()
			n, err := io.ReadFull(source, *buf)
			r.nsRead.Add(int64(time.Since(start)))
			if err == io.EOF {
				eof = true
				break
			}
			if err != nil && err != io.ErrUnexpectedEOF {
				return err
			}
			r.read(n)
			plan.Size += int64(n)
			index++
			raw := (*buf)[:n]
			start = time.Now()
			if sparse && bytes.Equal(raw, imagingZero[:n]) {
				r.nsHash.Add(int64(time.Since(start)))
				if err := r.cpuWait(ctx, start); err != nil {
					return err
				}
				continue
			}
			h := sha256.Sum256(raw)
			switch {
			case sparse:
				seal.add(index-1, h)
			case m.Native.Method == linuxFilesMethod:
				sum.Write(h[:])
			default:
				sum.Write(raw)
			}
			mac := hmac.New(sha256.New, c.dedup[:])
			mac.Write(raw)
			id := [32]byte(mac.Sum(nil))
			r.nsHash.Add(int64(time.Since(start)))
			if err := r.cpuWait(ctx, start); err != nil {
				return err
			}
			batch = append(batch, imagingPart{index - 1, raw, id, plan.Size})
			ids = append(ids, map[string]string{"id": hex.EncodeToString(id[:])})
		}
		if len(batch) == 0 {
			break
		}
		data, _, err := t.postMap(ctx, "probe/", map[string]any{"parts": ids})
		if err != nil {
			return err
		}
		var answer struct{ Missing []string }
		if json.Unmarshal(data, &answer) != nil || answer.Missing == nil {
			return errors.New("missing backup probe result")
		}
		missing := map[string]bool{}
		for _, id := range answer.Missing {
			missing[id] = true
		}
		for j, p := range batch {
			item := pendingChunk{Index: p.i, Size: len(p.raw), ID: ids[j]["id"]}
			if missing[item.ID] && !seen[p.sum] {
				if err := r.gate(ctx); err != nil {
					return err
				}
				start := time.Now()
				encoded, err := packer.pack(&slot, p.raw)
				if m.Codec != "none" {
					r.nsCompress.Add(int64(time.Since(start)))
				}
				if err != nil {
					return err
				}
				before := time.Now()
				payload := c.encrypt(p, encoded)
				r.nsEncrypt.Add(int64(time.Since(before)))
				if err := r.cpuWait(ctx, start); err != nil {
					return err
				}
				if len(payload) > maxEntry || pos+int64(len(payload)) > budget-reserve {
					return errors.New("encoded block exceeds backup cache budget")
				}
				if _, err = f.Write(payload); err != nil {
					return err
				}
				item.Start, item.Length = pos, len(payload)
				pos += int64(len(payload))
				r.cachePeak.Store(max(r.cachePeak.Load(), pos+cacheMetadataAllowance))
				seen[p.sum] = true
			}
			plan.Chunks = append(plan.Chunks, item)
		}
	}
	plan.Fields = map[string]any{}
	if s, ok := source.(interface{ SealFields() map[string]any }); ok {
		maps.Copy(plan.Fields, s.SealFields())
	}
	plan.Digest = hex.EncodeToString(sum.Sum(nil))
	if sparse {
		plan.Digest, plan.Fields["parts"] = seal.sum(plan.Size), seal.parts
	}
	plan.Fields["sha256"], plan.Fields["size"] = plan.Digest, plan.Size
	plan.Snapshot, plan.Read, plan.Hash = r.nsSnapshot.Load(), r.nsRead.Load(), r.nsHash.Load()
	plan.Compress, plan.Encrypt, plan.Lookup = r.nsCompress.Load(), r.nsEncrypt.Load(), r.nsLookup.Load()
	r.mu.Lock()
	plan.Metrics = r.metrics
	r.mu.Unlock()
	plan.Skipped = r.skipped.Load()
	plan.Peak = r.cachePeak.Load()
	return f.Sync()
}

type backupCursor struct {
	Offset, Network, Lookup, Upload, BytesSent, BlocksNew, RawNew, PayloadNew int64
}

func (t *imagingTransfer) uploadV2(ctx context.Context, m imagingManifest, source io.Reader) error {
	r := t.run
	mib := r.claim.Capture.CacheMiB
	if mib == 0 {
		mib = 512
	}
	if mib < 8 || mib > 4096 {
		return errors.New("backup cache must be 8–4096 MiB")
	}
	capacity := int64(mib) << 20
	c, err := r.claim.Storage.cipher(m.Codec)
	if err != nil {
		return err
	}
	defer clear(c.dedup[:])
	dir := r.a.backupSpool()
	if !filepath.IsAbs(dir) {
		return errors.New("no persistent agent directory for backup")
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if fi, e := os.Lstat(dir); e != nil || !fi.IsDir() || runtime.GOOS != "windows" && fi.Mode().Perm()&0022 != 0 {
		return errors.New("unsafe backup cache directory")
	}
	if err = syncDir(filepath.Dir(dir)); err != nil {
		return err
	}
	path := func(name string) string { return filepath.Join(dir, name) }
	for _, name := range []string{"", "blocks", "map", "cursor", "image"} {
		if fi, e := os.Lstat(path(name)); e == nil && (fi.Mode()&os.ModeSymlink != 0 || name != "" && !fi.Mode().IsRegular()) {
			return errors.New("unsafe backup checkpoint path")
		}
	}
	// A hard stop during atomic replacement may leave its private temp file.
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		for _, name := range []string{"map", "cursor", "image"} {
			if matched, _ := filepath.Match(name+".*.tmp", entry.Name()); matched {
				if e := os.Remove(path(entry.Name())); e != nil {
					return e
				}
			}
		}
	}
	data, status, err := t.requestRetry(ctx, "POST", "begin/", nil, "")
	if err != nil {
		return err
	}
	var answer struct {
		Offset int64
		Staged []string
	}
	if status != http.StatusNoContent {
		if err = json.Unmarshal(data, &answer); err != nil {
			return err
		}
	}
	aad := []byte("ULBK spool/" + m.Image + "/" + r.claim.Run)
	var plan pendingMap
	resume := r.a.pendingBackup() == m.Image
	if !resume {
		if answer.Offset != 0 || source == nil {
			return errors.New("missing local backup checkpoint")
		}
		for _, name := range []string{"image", "cursor", "map", "blocks"} {
			if err = os.Remove(path(name)); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	flags := os.O_RDONLY
	if !resume {
		flags = os.O_RDWR | os.O_CREATE | os.O_EXCL
	}
	f, err := os.OpenFile(path("blocks"), flags, 0600)
	if err != nil {
		return err
	}
	// Without a complete authenticated tail map a new live view cannot
	// safely be appended to the committed prefix of a previous snapshot.
	defer func() {
		f.Close()
		if !resume && r.a.pendingBackup() != m.Image {
			for _, name := range []string{"blocks", "map", "cursor"} {
				if e := os.Remove(path(name)); e != nil && !os.IsNotExist(e) {
					r.logf("Cache cleanup %s: %v", name, e)
				}
			}
		}
	}()
	p := &imagingPipe{t: t, m: m, streams: 1}
	if in := t.ingest(ctx); in != nil {
		p.url, p.streams = in.URL, min(max(in.Streams, 1), imagingPartsWindow)
		p.tokens.t = t
		p.tokens.set(*in)
		p.m.Codec = "v2"
		client := *t.client
		client.Timeout, p.client, p.timeout = 0, &client, t.client.Timeout*time.Duration(p.streams)
	}
	r.mu.Lock()
	r.workers, r.streams = 1, p.streams
	r.mu.Unlock()
	if resume {
		info, statErr := os.Stat(path("map"))
		dataInfo, dataErr := f.Stat()
		if statErr != nil || dataErr != nil || info.Size()+dataInfo.Size()+cacheMetadataAllowance > capacity {
			return errors.New("local checkpoint missing or exceeds cache limit")
		}
		encrypted, err := os.ReadFile(path("map"))
		if err != nil || len(encrypted) < 12 {
			return errors.New("missing local backup map")
		}
		plain, err := c.Open(nil, encrypted[:12], encrypted[12:], aad)
		if err != nil {
			return errors.New("local backup map authentication failed")
		}
		decoder := json.NewDecoder(bytes.NewReader(plain))
		decoder.UseNumber()
		if err = decoder.Decode(&plan); err != nil {
			return err
		}
		if plan.Base > answer.Offset {
			return errors.New("server lost an evicted checkpoint")
		}
		r.cachePeak.Store(max(plan.Peak, info.Size()+dataInfo.Size()+cacheMetadataAllowance))
		r.skipped.Store(plan.Skipped)
		r.mu.Lock()
		r.metrics = plan.Metrics
		r.mu.Unlock()
		var cursor backupCursor
		if raw, err := os.ReadFile(path("cursor")); err == nil {
			if err = json.Unmarshal(raw, &cursor); err != nil {
				return err
			}
			if cursor.Offset > answer.Offset {
				return errors.New("server lost a confirmed checkpoint")
			}
		}
		// An acknowledged private PUT may precede the last checkpoint,
		// or a checkpoint reply may have been lost. Count those chunks once.
		staged := map[string]bool{}
		for _, id := range answer.Staged {
			staged[id] = true
		}
		for j := range plan.Chunks {
			item := &plan.Chunks[j]
			if item.Length > 0 && item.end() > cursor.Offset && (item.end() <= answer.Offset || staged[item.ID]) {
				cursor.BlocksNew++
				cursor.RawNew += int64(item.Size)
				cursor.PayloadNew += int64(item.Length)
				cursor.BytesSent += int64(item.Length)
				item.Length = 0
			}
		}
		r.mu.Lock()
		r.bytesRead, r.blocksRead = plan.Size, (plan.Size+imagingBlock-1)/imagingBlock
		r.bytesSent, r.blocksNew, r.rawNew, r.payloadNew = cursor.BytesSent, cursor.BlocksNew, cursor.RawNew, cursor.PayloadNew
		r.mu.Unlock()
		r.nsSnapshot.Store(plan.Snapshot)
		r.nsRead.Store(plan.Read)
		r.nsHash.Store(plan.Hash)
		r.nsCompress.Store(plan.Compress)
		r.nsEncrypt.Store(plan.Encrypt)
		r.nsLookup.Store(max(plan.Lookup, cursor.Lookup))
		r.nsNet.Store(cursor.Network)
		r.nsUpload.Store(cursor.Upload)
		r.logf("Resuming encrypted backup at confirmed offset %d.", answer.Offset)
	} else {
		if err = t.freeze(ctx, m, source, c, f, &plan, p, capacity); err != nil {
			return err
		}
		plain, err := json.Marshal(plan)
		if err != nil {
			return err
		}
		info, e := f.Stat()
		if e != nil {
			return e
		}
		peak := info.Size() + int64(len(plain)) + int64(c.NonceSize()+c.Overhead()) + cacheMetadataAllowance
		budget, e := cacheRoom(dir, capacity, info.Size())
		if e != nil {
			return e
		}
		if peak > budget {
			return errors.New("backup map exceeds cache budget")
		}
		r.cachePeak.Store(max(peak, r.cachePeak.Load()))
		nonce := make([]byte, c.NonceSize())
		rand.Read(nonce)
		if err = writeFileSynced(path("map"), c.Seal(nonce, nonce, plain, aad), 0600); err != nil {
			return err
		}
		if err = writeFileSynced(path("image"), []byte(m.Image), 0600); err != nil {
			return err
		}
	}
	// A restart needs both the frozen map and its marker. Refuse to
	// publish ranges if persisting their directory failed.
	if err = syncDir(dir); err != nil {
		return err
	}
	if _, err = p.drain(ctx, f, plan.Chunks, plan.Base, answer.Offset); err != nil {
		return err
	}
	if err = t.sealUpload(ctx, m, plan.Fields, imagingSparse(m.Native.Method), plan.Size, plan.Digest); err != nil {
		return err
	}
	f.Close()
	for _, name := range []string{"image", "blocks", "map", "cursor"} {
		if err = os.Remove(path(name)); err != nil && !os.IsNotExist(err) {
			r.logf("Unable to clean up encrypted backup %s.", name)
		}
	}
	return nil
}

func (p *imagingPipe) drain(ctx context.Context, f *os.File, chunks []pendingChunk, offset, confirmed int64) (int64, error) {
	r := p.t.run
	for len(chunks) > 0 {
		n := min(imagingPartsWindow, len(chunks))
		group := chunks[:n]
		chunks = chunks[n:]
		end := group[n-1].end()
		if end <= confirmed {
			offset = end
			continue
		}
		if offset < confirmed {
			return offset, errors.New("server offset outside checkpoint boundary")
		}
		if err := p.sendGroup(ctx, f, group, offset, end); err != nil {
			return offset, err
		}
		offset = end
		r.mu.Lock()
		cursor := backupCursor{offset, r.nsNet.Load(), r.nsLookup.Load(), r.nsUpload.Load(), r.bytesSent, r.blocksNew, r.rawNew, r.payloadNew}
		r.mu.Unlock()
		b, _ := json.Marshal(cursor)
		if err := writeFileSynced(filepath.Join(r.a.backupSpool(), "cursor"), b, 0600); err != nil {
			return offset, err
		}
	}
	if offset < confirmed {
		return offset, errors.New("server offset beyond backup")
	}
	return offset, nil
}

func (p *imagingPipe) sendGroup(ctx context.Context, f *os.File, group []pendingChunk, offset, end int64) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	entries := make([]map[string]any, len(group))
	jobs := make(chan pendingChunk, len(group))
	for i, item := range group {
		entries[i] = map[string]any{"i": item.Index, "size": item.Size, "id": item.ID}
		if item.Length > 0 {
			jobs <- item
		}
	}
	close(jobs)
	var wg sync.WaitGroup
	for range min(p.streams, len(jobs)) {
		wg.Go(func() {
			p.stage(cancel, func() error {
				defer p.t.run.ioPriority()()
				for item := range jobs {
					if err := p.t.run.gate(ctx); err != nil {
						return err
					}
					b := make([]byte, item.Length)
					if _, err := f.ReadAt(b, item.Start); err != nil {
						return err
					}
					pc := &imagingPiece{imagingPart: imagingPart{i: item.Index, raw: imagingZero[:item.Size]}, payload: b}
					if _, err := hex.Decode(pc.sum[:], []byte(item.ID)); err != nil {
						return err
					}
					if p.url != "" {
						if err := p.put(ctx, pc); err != nil {
							return err
						}
					} else {
						if err := p.t.run.charge(ctx, len(b)); err != nil {
							return err
						}
						_, status, err := p.t.requestRetry(ctx, "PUT", pc.path(), b, "application/octet-stream")
						if err != nil {
							return err
						}
						raw := 0
						if status == http.StatusCreated {
							raw = item.Size
						}
						p.t.run.uploaded(raw, len(b))
					}
				}
				return nil
			})
		})
	}
	wg.Wait()
	if err := context.Cause(ctx); err != nil {
		return err
	}
	data, status, err := p.t.postMap(ctx, "parts/", map[string]any{"offset": offset, "parts": entries})
	if err != nil && status != http.StatusConflict {
		return err
	}
	var response struct{ Offset int64 }
	if json.Unmarshal(data, &response) != nil || response.Offset != end {
		return fmt.Errorf("unconfirmed backup range %d-%d", offset, end)
	}
	return nil
}
