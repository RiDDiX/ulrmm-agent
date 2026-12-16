// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

func tccAccess(open func(string) error) error {
	err := open("/Library/Application Support/com.apple.TCC/TCC.db")
	if os.IsPermission(err) || errors.Is(err, os.ErrPermission) {
		return errors.New("macOS denied access. Grant Full Disk Access to the ULRMM agent in Privacy & Security, restart the service and retry")
	}
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("Full Disk Access preflight: %w", err)
	}
	return nil
}

// Keep our own named APFS snapshot. Deleting a timestamp selected from
// tmutil output could delete a concurrent Time Machine backup.
type apfsOps struct {
	snapshot func(string, string, bool) error
	command  func(context.Context, string, ...string) (string, error)
}

func (op apfsOps) drop(ctx context.Context, a *Agent, s snapshotRecord) error {
	if s.Kind != "apfs" || !snapshotTag.MatchString(s.ID) || s.Mount != filepath.Join(a.captureDir(), s.ID) || s.Target != s.ID || !filepath.IsAbs(s.Origin) {
		return errors.New("invalid APFS snapshot ownership record")
	}
	if fi, e := os.Lstat(s.Mount); e == nil {
		if !fi.IsDir() {
			return errors.New("invalid APFS mount point")
		}
		// A new directory shares its parent's filesystem until mount_apfs succeeds.
		if _, e = op.command(ctx, "/sbin/umount", s.Mount); e != nil {
			if empty, readErr := os.ReadDir(s.Mount); readErr != nil || len(empty) != 0 {
				return e
			}
		}
		if e = os.Remove(s.Mount); e != nil {
			return e
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	if e := op.snapshot(s.Origin, s.ID, false); e != nil && !os.IsNotExist(e) {
		return e
	}
	return removeRecord(a, s)
}
func (op apfsOps) mount(ctx context.Context, a *Agent, v *captureView, root string) (string, error) {
	s := newRecord("apfs")
	s.Target = s.ID
	s.Origin = root
	s.Mount = filepath.Join(a.captureDir(), s.ID)
	if e := s.save(a); e != nil {
		return "", e
	}
	v.onClose(func() error { return op.drop(context.Background(), a, s) })
	if err := op.snapshot(root, s.ID, true); err != nil {
		return "", fmt.Errorf("APFS snapshot creation requires local snapshot privileges and Full Disk Access: %w", err)
	}
	if err := os.Mkdir(s.Mount, 0700); err != nil {
		return "", err
	}
	_, err := op.command(ctx, "/sbin/mount_apfs", "-o", "rdonly,nobrowse,nosuid,nodev", "-s", s.ID, root, s.Mount)
	return s.Mount, err
}
