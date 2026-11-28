// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build windows

package agent

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// x86 stdcall: a by-value GUID is pushed on the stack as four 32-bit words.
func vssGUIDArgs(g *windows.GUID) []uintptr {
	w := (*[4]uint32)(unsafe.Pointer(g))
	return []uintptr{uintptr(w[0]), uintptr(w[1]), uintptr(w[2]), uintptr(w[3])}
}
