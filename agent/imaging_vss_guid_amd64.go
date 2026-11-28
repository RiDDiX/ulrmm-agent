// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build windows

package agent

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// x64: a 16-byte struct passed by value goes by reference to a caller-owned copy.
func vssGUIDArgs(g *windows.GUID) []uintptr { return []uintptr{uintptr(unsafe.Pointer(g))} }
