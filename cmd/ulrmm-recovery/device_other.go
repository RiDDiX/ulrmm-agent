// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build !linux && !windows

package main

import (
	"errors"
	"os"
)

func openDevice(string) (*os.File, int64, int64, error) {
	return nil, 0, 0, errors.New("use Linux recovery media or WinPE")
}
func (*session) universal(manifest) error { return errors.New("unsupported recovery platform") }
