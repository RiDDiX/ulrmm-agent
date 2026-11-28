// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build !linux && !windows

package agent

import "errors"

func ImagingStreamCommand([]string) error {
	return errors.New("live file backup requires Linux")
}
