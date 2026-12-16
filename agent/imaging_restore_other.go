// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build !windows && !linux && !darwin

package agent

import (
	"archive/tar"
	"os"
)

func applyXattrs(*os.File, *tar.Header) error { return nil }
