// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build !windows

package agent

import "context"

// nativeImagingCapabilities: one method on these systems.
func nativeImagingCapabilities(ctx context.Context) (ImagingCapability, []ImagingCapability) {
	c := nativeImagingCapability(ctx)
	return c, []ImagingCapability{c}
}
