// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build !windows

package agent

import (
	"archive/tar"
	"os"
)

func platformMetadata(f *os.File, h *tar.Header) error {
	if os.Geteuid() == 0 && h.Uid >= 0 && h.Gid >= 0 {
		if err := f.Chown(h.Uid, h.Gid); err != nil {
			return err
		}
	}
	if err := f.Chmod(os.FileMode(h.Mode) & 0777); err != nil {
		return err
	}
	return applyXattrs(f, h)
}
