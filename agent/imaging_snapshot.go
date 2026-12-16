// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type snapshotRecord struct {
	ID, Kind, Target, Mount, Origin, FSID string
}

var snapshotTag = regexp.MustCompile("^ulrmm-[a-f0-9]{32}$")

func newRecord(kind string) snapshotRecord {
	var id [16]byte
	rand.Read(id[:])
	return snapshotRecord{Kind: kind, ID: "ulrmm-" + hex.EncodeToString(id[:])}
}
func (s snapshotRecord) path(a *Agent) string { return filepath.Join(a.captureDir(), s.ID+".pending") }
func (s snapshotRecord) save(a *Agent) error {
	if err := saveState(s.path(a), s); err != nil {
		return err
	}
	return syncDir(a.captureDir())
}
func removeRecord(a *Agent, s snapshotRecord) error {
	if e := os.Remove(s.path(a)); e != nil && !os.IsNotExist(e) {
		return e
	}
	return syncDir(a.captureDir())
}
func reapRecords(ctx context.Context, a *Agent, drop func(context.Context, *Agent, snapshotRecord) error) error {
	dir := a.captureDir()
	fi, e := os.Lstat(dir)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	if !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
		return errors.New("unsafe snapshot state directory")
	}
	files, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	var problems []error
	for _, f := range files {
		if !f.Type().IsRegular() || !strings.HasSuffix(f.Name(), ".pending") {
			continue
		}
		var rec snapshotRecord
		b, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil || json.Unmarshal(b, &rec) != nil || !snapshotTag.MatchString(rec.ID) || f.Name() != rec.ID+".pending" {
			problems = append(problems, fmt.Errorf("ignoring invalid snapshot record %q", f.Name()))
			continue
		}
		if err = drop(ctx, a, rec); err != nil {
			problems = append(problems, err)
			continue
		}
		message := fmt.Sprintf("Recovered orphaned %s snapshot %s", rec.Kind, rec.ID)
		a.Logger.Warnln(message)
		a.imaging.mu.Lock()
		if len(a.imaging.recovered) < imagingLogMax {
			a.imaging.recovered = append(a.imaging.recovered, message)
		}
		a.imaging.mu.Unlock()
	}
	return errors.Join(problems...)
}
func (v *captureView) onClose(fn func() error) {
	previous := v.close
	v.close = func() error {
		err := fn()
		if previous != nil {
			return errors.Join(err, previous())
		}
		return err
	}
}
func (v *captureView) onSuccess(fn func() error) {
	prev := v.success
	v.success = func() error {
		if prev != nil {
			if err := prev(); err != nil {
				return err
			}
		}
		return fn()
	}
}
func (v *captureView) track(ctx context.Context, cbt CBTProvider) {
	mode, e := cbt.Changes(ctx, v)
	if e != nil {
		v.metrics.Reason = e.Error()
		return
	}
	v.metrics.Mode = mode
}
