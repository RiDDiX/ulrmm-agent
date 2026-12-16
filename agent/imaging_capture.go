// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

type captureOptions struct {
	omit          []string
	CacheMiB      int      `json:"cache_mib"`
	Mode          string   `json:"mode"`
	Source        string   `json:"source"`
	Include       []string `json:"include"`
	Exclude       []string `json:"exclude"`
	MaxSize       int64    `json:"max_size"`
	Encryption    string   `json:"encryption"`
	WriterPolicy  string   `json:"writer_policy"`
	ExcludePaging bool     `json:"exclude_paging"`
	ExcludeShadow bool     `json:"exclude_shadow"`
	SnapshotMiB   int      `json:"snapshot_mib"`
	Freeze        bool     `json:"freeze"`
}

const captureMethod = "native-stream-v3"

func (o captureOptions) extended() bool { return o.Mode != "" && o.Mode != "native" }

// The supplementary provider is sent separately. Older servers continue to
// see exactly their original native methods, and cannot select this one.
func (a *Agent) captureCapability(primary ImagingCapability) ImagingCapability {
	id := strings.ToLower(primary.DeviceUUID)
	if !vssDeviceUUID.MatchString(id) || id == "00000000-0000-0000-0000-000000000000" || id == "ffffffff-ffff-ffff-ffff-ffffffffffff" {
		digest := sha256.Sum256([]byte("ULRMM capture endpoint/" + a.AgentID))
		id = vssGUID(digest[:16])
	}
	return ImagingCapability{Method: captureMethod, SourceID: "capture-" + id, DeviceUUID: id,
		Size: max(512, primary.Size), SectorSize: 512, Ready: true, Encryption: "storage-v2", BootMode: primary.BootMode,
		Scope:    "Encrypted disk, partition or file capture selected by policy.",
		Recovery: "Read the capture manifest before restoring the disk stream or PAX archive."}
}

type writerResult struct {
	Name     string `json:"name"`
	State    string `json:"state"`
	Error    string `json:"error"`
	Included bool   `json:"included"`
}
type captureMetrics struct {
	Engine, Mode, Reason, Consistency string
	Writers                           []writerResult
}

func (r *imagingRun) captureCounters(dst map[string]any) {
	m := r.metrics
	if m.Engine == "" {
		m.Engine = map[string]string{"windows": "native-windows", "linux": "native-linux", "darwin": "time-machine"}[runtime.GOOS]
		if m.Engine == "" {
			m.Engine = "native"
		}
	}
	if m.Consistency == "" {
		m.Consistency = "not_requested"
	}
	if m.Mode == "" {
		m.Mode = "raw_full"
	}
	dst["snapshot_engine"] = m.Engine
	dst["cbt_mode"] = m.Mode
	dst["cbt_fallback_reason"] = clip(m.Reason, 512)
	dst["app_consistency_status"] = m.Consistency
	dst["blocks_skipped_unallocated"] = r.skipped.Load()
	if len(m.Writers) > 0 {
		dst["vss_writers"] = m.Writers
	}
}

// Providers must return a view that remains valid until Close. Only Finish
// acknowledges a successful, sealed transfer. Close alone means abort.
type SnapshotProvider interface {
	Snapshot(context.Context, *imagingRun, captureOptions) (*captureView, error)
	Reap(context.Context, *Agent) error
}
type BlockBitmapReader interface {
	Free(offset, length int64) bool
}
type CBTProvider interface {
	Changes(context.Context, *captureView) (string, error)
}

var snapshotProvider SnapshotProvider

type captureView struct {
	io.Reader
	layout   map[string]any
	metrics  captureMetrics
	close    func() error
	success  func() error
	validate func() error
	once     sync.Once
}

func (v *captureView) Read(p []byte) (int, error) {
	n, err := v.Reader.Read(p)
	if err == io.EOF && v.validate != nil {
		if e := v.validate(); e != nil {
			return n, e
		}
	}
	return n, err
}

func (v *captureView) Close() (err error) {
	v.once.Do(func() {
		if v.close != nil {
			err = v.close()
		}
	})
	return
}
func (v *captureView) Finish() error {
	if v.success != nil {
		return v.success()
	}
	return nil
}
func (v *captureView) SealFields() map[string]any { return map[string]any{"layout": v.layout} }
func newView(o captureOptions) *captureView {
	return &captureView{layout: map[string]any{"version": 1, "source": o.Source, "mode": o.Mode}, metrics: captureMetrics{Mode: "raw_full", Consistency: "crash_consistent"}}
}
func (r *imagingRun) startSnapshot(ctx context.Context) (io.ReadCloser, error) {
	if snapshotProvider == nil {
		return nil, errors.New("no native snapshot provider on this platform")
	}
	o := r.claim.Capture
	if r.claim.Storage == nil || o.Source == "" || strings.ContainsRune(o.Source, 0) {
		return nil, errors.New("invalid or unencrypted capture policy")
	}
	// Never let an archive recursively capture its own evolving spool.
	if o.Mode == "files" {
		for _, folder := range []string{r.a.backupSpool(), r.a.captureDir()} {
			if rel, e := filepath.Rel(o.Source, folder); e == nil && filepath.IsLocal(rel) {
				o.omit = append(o.omit, filepath.ToSlash(rel))
			}
		}
	}
	v, err := snapshotProvider.Snapshot(ctx, r, o)
	if v != nil {
		r.mu.Lock()
		r.metrics = v.metrics
		r.mu.Unlock()
		if v.metrics.Reason != "" {
			r.logf("CBT: %s", v.metrics.Reason)
		}
		if err != nil {
			err = errors.Join(err, v.Close())
		}
	}
	if err != nil {
		r.logf("Snapshot: %v", err)
		return nil, &imagingStreamError{reason: err.Error()}
	}
	return v, nil
}
func (a *Agent) reapSnapshots(ctx context.Context) {
	if snapshotProvider != nil && !imagingBusy.Load() && filepath.IsAbs(a.captureDir()) {
		if err := snapshotProvider.Reap(ctx, a); err != nil {
			a.Logger.Warnln("Snapshot cleanup:", err)
		}
	}
}

// Use argument vectors only. No shell expansion of a policy path or volume.
func captureCommand(ctx context.Context, tool string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	var tail imagingTail
	cmd.Stderr = &tail
	out, err := boundedOutput(cmd, 32<<20)
	if err != nil {
		return "", fmt.Errorf("%s: %w %s", tool, err, tail.last())
	}
	return strings.TrimSpace(string(out)), nil
}

// Whole unallocated chunks have defined zero contents in the logical image.
type bitmapStream struct {
	disk      io.ReaderAt
	pos, size int64
	bitmap    BlockBitmapReader
	run       *imagingRun
}

func (s *bitmapStream) Read(buf []byte) (int, error) {
	if s.pos >= s.size {
		return 0, io.EOF
	}
	n := min(len(buf), imagingBlock-int(s.pos%imagingBlock))
	if int64(n) > s.size-s.pos {
		n = int(s.size - s.pos)
	}
	if s.bitmap != nil && s.bitmap.Free(s.pos, int64(n)) {
		clear(buf[:n])
		if s.pos%imagingBlock == 0 && (n == imagingBlock || s.pos+int64(n) == s.size) {
			s.run.skipped.Add(1)
		}
	} else if count, err := s.disk.ReadAt(buf[:n], s.pos); err != nil || count != n {
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		return 0, err
	}
	s.pos += int64(n)
	return n, nil
}

func captureMatch(pattern, name string) (bool, error) {
	pattern = strings.TrimPrefix(strings.TrimSuffix(strings.ReplaceAll(pattern, "\\", "/"), "/"), "/")
	if pattern == "" || pattern == "." {
		return true, nil
	}
	if path.Clean(pattern) != pattern || strings.HasPrefix(pattern, "../") || pattern == ".." {
		return false, errors.New("invalid archive filter")
	}
	if name == pattern || strings.HasPrefix(name, pattern+"/") {
		return true, nil
	}
	if !strings.Contains(pattern, "/") {
		return path.Match(pattern, path.Base(name))
	}
	// ** crosses directories. Other wildcards match one path segment.
	p := strings.Split(pattern, "/")
	n := strings.Split(name, "/")
	active := map[int]bool{0: true}
	for _, part := range p {
		next := map[int]bool{}
		for i := range active {
			if part == "**" {
				for j := i; j <= len(n); j++ {
					next[j] = true
				}
				continue
			}
			if i < len(n) {
				ok, e := path.Match(part, n[i])
				if e != nil {
					return false, e
				}
				if ok {
					next[i+1] = true
				}
			}
		}
		active = next
	}
	return active[len(n)], nil
}
func matchesAny(patterns []string, name string) (bool, error) {
	for _, p := range patterns {
		matched, err := captureMatch(p, name)
		if err != nil || matched {
			return matched, err
		}
	}
	return false, nil
}

type archiveMetadata func(string, fs.FileInfo, *tar.Header) (string, error)

func archiveTree(ctx context.Context, out io.Writer, root string, o captureOptions, metadata archiveMetadata) error {
	for _, list := range [][]string{o.Include, o.Exclude} {
		for _, pattern := range list {
			if _, e := path.Match(strings.ReplaceAll(pattern, "\\", "/"), ""); e != nil {
				return e
			}
		}
	}
	counter := &tarCounter{w: out}
	tw := tar.NewWriter(counter)
	links := map[string]string{}
	// WalkDir orders entries lexically and never follows a symlink.
	err := filepath.WalkDir(root, func(file string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(root, file)
		if err != nil {
			return err
		}

		if rel == "." && !d.IsDir() {
			rel = filepath.Base(file)
		}
		name := filepath.ToSlash(rel)
		if !fs.ValidPath(name) || strings.Contains(name, "\\") {
			return fmt.Errorf("unsafe archive path %q", name)
		}
		for _, own := range o.omit {
			if name == own {
				if d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
		}
		exclude, err := matchesAny(o.Exclude, name)
		if err != nil {
			return err
		}
		if exclude {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if len(o.Include) > 0 && !d.IsDir() {
			include, err := matchesAny(o.Include, name)
			if err != nil || !include {
				return err
			}
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSocket != 0 || info.Mode().IsRegular() && o.MaxSize > 0 && info.Size() > o.MaxSize {
			return nil
		}
		link := ""
		if info.Mode()&os.ModeSymlink != 0 {
			link, err = os.Readlink(file)
			if err != nil {
				return err
			}
		}
		h, err := tar.FileInfoHeader(info, link)
		if err != nil {
			return err
		}
		h.Name = name
		h.Format = tar.FormatPAX
		id, err := metadata(file, info, h)
		if err != nil {
			return err
		}
		if id != "" && info.Mode().IsRegular() {
			if first, ok := links[id]; ok {
				h.Typeflag = tar.TypeLink
				h.Linkname = first
				h.Size = 0
			} else {
				links[id] = name
			}
		}
		if err = writeAlignedHeader(tw, counter, h); err != nil {
			return err
		}
		if _, reparse := h.PAXRecords["ULRMM.reparse"]; reparse && d.IsDir() {
			return fs.SkipDir
		}
		if h.Typeflag != tar.TypeReg {
			return nil
		}
		f, err := os.Open(file)
		if err != nil {
			return err
		}
		defer f.Close()
		before, err := f.Stat()
		if err != nil || !os.SameFile(info, before) {
			return fmt.Errorf("source changed: %q", name)
		}
		if _, err = io.CopyN(tw, f, h.Size); err != nil {
			return err
		}
		after, err := f.Stat()
		if err != nil || after.Size() != h.Size || !after.ModTime().Equal(info.ModTime()) {
			return fmt.Errorf("source changed: %q", name)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return tw.Close()
}
func (v *captureView) archive(ctx context.Context, root string, o captureOptions, meta archiveMetadata) {
	v.layout["format"] = "pax"
	pr, pw := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		err := archiveTree(ctx, pw, root, o, meta)
		// An early EOF from a file or metadata reader is a capture failure.
		// Only a successfully closed tar writer may end the outer stream.
		if err != nil {
			err = fmt.Errorf("read capture archive: %w", err)
		}
		_ = pw.CloseWithError(err)
	}()
	old := v.close
	v.Reader = pr
	v.close = func() error {
		pr.Close()
		<-done
		if old != nil {
			return old()
		}
		return nil
	}
}

func (a *Agent) captureDir() string {
	return filepath.Join(filepath.Dir(a.backupSpool()), "backup-snapshots")
}
func stateName(a *Agent, source string) string {
	return filepath.Join(a.captureDir(), fmt.Sprintf("%x.json", sha256.Sum256([]byte(source))))
}
func saveState(path string, value any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if fi, e := os.Lstat(filepath.Dir(path)); e != nil || !fi.IsDir() || runtime.GOOS != "windows" && fi.Mode().Perm()&0022 != 0 {
		return errors.New("unsafe snapshot state directory")
	}
	return writeFileSynced(path, data, 0600)
}

func boundedOutput(cmd *exec.Cmd, limit int64) ([]byte, error) {
	pipe, e := cmd.StdoutPipe()
	if e != nil {
		return nil, e
	}
	if e = cmd.Start(); e != nil {
		return nil, e
	}
	b, e := io.ReadAll(io.LimitReader(pipe, limit+1))
	if int64(len(b)) > limit {
		e = errors.New("snapshot metadata exceeds bounded output buffer")
	}
	if e != nil {
		_ = cmd.Process.Kill()
	}
	return b, errors.Join(e, cmd.Wait())
}
