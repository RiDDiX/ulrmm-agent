// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type pushCommand struct{ ID, Directory, Conflict string }
type pushReport struct {
	ID      string `json:"id"`
	OK      bool   `json:"ok"`
	Written int    `json:"files_written"`
	Skipped int    `json:"files_skipped"`
}

func (a *Agent) receiveRecovery(ctx context.Context, path string) error {
	r, err := a.rClient.R().SetContext(ctx).Get(path)
	if err != nil {
		return err
	}
	if r.StatusCode() == 204 {
		return nil
	}
	if err = a.imagingAnswerError(r); err != nil {
		return err
	}
	var cmd pushCommand
	if r.StatusCode() != 200 || r.Header().Get(imagingOpened) != "1" || json.Unmarshal(r.Body(), &cmd) != nil || len(cmd.ID) != 36 || !filepath.IsLocal(cmd.ID) || strings.ContainsAny(cmd.ID, "/\\:") {
		return errors.New("invalid or unsealed restore command")
	}
	report := pushReport{ID: cmd.ID}
	started := time.Now()
	imagingBusy.Store(true)
	defer imagingBusy.Store(false)
	stream, err := a.streamGet(ctx, path, "job", cmd.ID)
	if err == nil {
		defer stream.RawBody().Close()
		if stream.StatusCode() != 200 || stream.RawResponse.Request.URL.String() != stream.Request.RawRequest.URL.String() {
			err = fmt.Errorf("restore stream refused (%d)", stream.StatusCode())
		} else {
			if cmd.Directory == "" && cmd.Conflict != "custom_target_dir" {
				cmd.Directory = filepath.Join(os.TempDir(), "ULRMM-Restore-"+cmd.ID)
				err = os.Mkdir(cmd.Directory, 0700)
			}
			if err == nil {
				err = restoreArchive(stream.RawBody(), cmd.Directory, cmd.Conflict, &report)
			}
		}
	}
	report.OK = err == nil
	ack, e := a.rClient.R().SetContext(ctx).SetBody(map[string]any{"id": cmd.ID, "ok": report.OK, "files_written": report.Written, "files_skipped": report.Skipped, "restore_duration_ms": time.Since(started).Milliseconds()}).Post(path)
	if e == nil && ack.StatusCode() != 204 {
		e = errors.New("restore report rejected")
	}
	return errors.Join(err, e)
}

func restoreArchive(source io.Reader, directory, conflict string, report *pushReport) error {
	if !filepath.IsAbs(directory) || filepath.Clean(directory) != directory {
		return errors.New("choose an absolute recovery folder")
	}
	switch conflict {
	case "skip", "overwrite", "rename", "custom_target_dir":
	default:
		return errors.New("unknown conflict strategy")
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	resolved, err := filepath.EvalSymlinks(directory)
	if err != nil || resolved != directory {
		return errors.New("linked recovery folder refused")
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer root.Close()
	gz, err := gzip.NewReader(source)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var dirs []*tar.Header
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return e
		}
		if !fs.ValidPath(h.Name) || h.Name == "." || len(h.Name) > 4096 || h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeDir {
			return errors.New("unsafe recovery entry")
		}
		name, e := filepath.Localize(h.Name)
		if e != nil {
			return e
		}
		parent := filepath.Dir(name)
		if e = root.MkdirAll(parent, 0700); e != nil {
			return e
		}
		for path := parent; path != "."; path = filepath.Dir(path) {
			st, e := root.Lstat(path)
			if e != nil || !st.IsDir() {
				return errors.New("unsafe recovery parent")
			}
		}
		st, e := root.Lstat(name)
		if e != nil && !os.IsNotExist(e) {
			return e
		}
		if st != nil && st.Mode()&os.ModeSymlink != 0 {
			return errors.New("refusing destination link")
		}
		if h.Typeflag == tar.TypeDir {
			if st == nil {
				if e = root.Mkdir(name, 0700); e != nil {
					return e
				}
			} else if !st.IsDir() {
				return errors.New("directory conflict")
			}
			if st == nil || conflict == "overwrite" {
				dirs = append(dirs, h)
			}
			continue
		}
		if st != nil && (conflict == "skip" || conflict == "custom_target_dir") {
			report.Skipped++
			continue
		}
		if e = restoreEntry(root, tr, h, name, conflict); e != nil {
			return e
		}
		report.Written++
	}
	if _, err = io.Copy(io.Discard, gz); err != nil {
		return err
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		h := dirs[i]
		name := filepath.FromSlash(h.Name)
		f, e := root.Open(name)
		if e != nil {
			return e
		}
		e = restoreMetadata(root, f, name, h)
		f.Close()
		if e != nil {
			return e
		}
	}
	return nil
}

func restoreEntry(root *os.Root, tr io.Reader, h *tar.Header, name, conflict string) error {
	// Keep restored ownership and mode private until the final rename/link.
	stage := filepath.Join(filepath.Dir(name), ".restore-"+rand.Text())
	if err := root.Mkdir(stage, 0700); err != nil {
		return err
	}
	defer root.Remove(stage)
	tmp := filepath.Join(stage, "data")
	f, e := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return e
	}
	defer root.Remove(tmp)
	defer f.Close()
	if _, e = io.CopyN(f, tr, h.Size); e != nil {
		return e
	}
	if e = restoreMetadata(root, f, tmp, h); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if conflict == "overwrite" {
		return root.Rename(tmp, name)
	}
	for i := 0; i < 10000; i++ {
		dest := name
		if i > 0 {
			dest = fmt.Sprintf("%s.restored-%d", name, i)
		}
		e = root.Link(tmp, dest)
		if conflict != "rename" || !os.IsExist(e) {
			return e
		}
	}
	return errors.New("too many destination conflicts")
}

func restoreMetadata(root *os.Root, f *os.File, name string, h *tar.Header) error {
	if err := platformMetadata(f, h); err != nil {
		return err
	}
	at := h.AccessTime
	if at.IsZero() {
		at = h.ModTime
	}
	return root.Chtimes(name, at, h.ModTime)
}
