// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build windows

package agent

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// ARM64: a composite of at most 16 bytes travels in two consecutive general
// registers. Derived from the ARM64 calling convention, not run on hardware.
func vssGUIDArgs(g *windows.GUID) []uintptr {
	w := (*[2]uint64)(unsafe.Pointer(g))
	return []uintptr{uintptr(w[0]), uintptr(w[1])}
}
