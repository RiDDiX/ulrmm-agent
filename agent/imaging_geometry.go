// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"git.riddix.de/RiDDiX/ulrmm-agent/internal/disklayout"
	"io"
)

type diskRegion = disklayout.Region

func diskLayout(reader io.ReaderAt, size, sector int64, layout map[string]any) ([]diskRegion, error) {
	return disklayout.Read(reader, size, sector, layout)
}
