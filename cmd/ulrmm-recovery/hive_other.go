// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build !windows

package main

import "os"

// Non-Windows fixture path. The live Windows client also enforces a DACL.
func protectBackup(path string) (*os.File, error) { return os.Open(path) }
