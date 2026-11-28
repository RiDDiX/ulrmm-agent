// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"errors"
	"runtime"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// The service fixes run first, so the capability sees their result.
func imagingOSChecks(autoSetup string, now int64, probe func() (ImagingCapability, []ImagingCapability)) (ImagingCapability, []ImagingCapability, []imagingCheck) {
	run := func(argv []string) error {
		_, err := CMD(argv[0], argv[1:], 60)
		return err
	}
	var list []imagingCheck
	for _, s := range [][2]string{{"win.vss_service", "VSS"}, {"win.swprv_service", "swprv"}} {
		var disabled bool
		err := withService(s[1], windows.SERVICE_QUERY_CONFIG, func(svc *mgr.Service) error {
			c, err := svc.Config()
			disabled = c.StartType == windows.SERVICE_DISABLED
			return err
		})
		list = append(list, imagingServiceCheck(s[0], s[1], disabled, err, autoSetup, run, now))
	}
	primary, all := probe()
	var h vssHost
	if primary.host != nil {
		h = *primary.host
	}
	list = append(list, imagingArchCheck(runtime.GOARCH, windowsAppxArch()))
	return primary, all, append(list, vssMethodChecks(primary, h,
		func() imagingCheck { return vssShadowStorageCheck(h, autoSetup, run, now) })...)
}

type vssShadowRow struct {
	Volume, DiffVolume string
	MaxSpace           uint64
}

func vssShadowRows() ([]vssShadowRow, error) {
	rows, err := wmiNS[vssShadowRow]("SELECT Volume, DiffVolume, MaxSpace FROM Win32_ShadowStorage", `root\CIMV2`)
	for i := range rows {
		rows[i].Volume, rows[i].DiffVolume = vssRefVolume(rows[i].Volume), vssRefVolume(rows[i].DiffVolume)
	}
	return rows, err
}

// vssShadowStorageCheck covers the NTFS volumes of the system disk, which
// every capture includes.
func vssShadowStorageCheck(h vssHost, autoSetup string, run func([]string) error, now int64) imagingCheck {
	rows, err := vssShadowRows()
	if err != nil {
		return imagingCheck{ID: "win.shadow_storage", State: "failed", Detail: "The shadow storage cannot be read: " + err.Error()}
	}
	sys, _ := h.systemDisk()
	var volumes []vssShadowStorage
	for _, v := range h.Volumes {
		if sys == nil || v.FS != "NTFS" || len(v.Extents) != 1 || v.Extents[0].Disk != sys.Number {
			continue
		}
		s := vssShadowStorage{Volume: v.ID, Mount: v.Mount, Size: v.Extents[0].Length}
		for _, r := range rows {
			if strings.EqualFold(r.Volume, v.ID) {
				s.Row, s.Diff, s.MaxSpace = true, r.DiffVolume, r.MaxSpace
			}
		}
		volumes = append(volumes, s)
	}
	// the exit code only: vssadmin's text is localized
	exit := func(argv []string) error {
		err := run(argv)
		if inner := errors.Unwrap(err); inner != nil {
			return inner
		}
		return err
	}
	return imagingShadowStorageCheck(volumes, autoSetup, exit, func(volume string) (uint64, error) {
		rows, err := vssShadowRows()
		for _, r := range rows {
			if strings.EqualFold(r.Volume, volume) {
				return r.MaxSpace, nil
			}
		}
		return 0, errors.Join(err, errors.New("the shadow storage row is gone"))
	}, now)
}
