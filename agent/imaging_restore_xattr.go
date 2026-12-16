// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build linux || darwin

package agent

import (
	"archive/tar"
	"golang.org/x/sys/unix"
	"os"
	"strings"
)

func applyXattrs(f *os.File, h *tar.Header) error {
	for k, v := range h.PAXRecords {
		name, ok := strings.CutPrefix(k, "SCHILY.xattr.")
		if ok && (strings.HasPrefix(name, "user.") || strings.HasPrefix(name, "com.apple.") || name == "system.posix_acl_access" || name == "system.posix_acl_default") {
			if e := unix.Fsetxattr(int(f.Fd()), name, []byte(v), 0); e != nil {
				return e
			}
		}
	}
	return nil
}
