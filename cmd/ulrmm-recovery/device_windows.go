// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var physical = regexp.MustCompile(`^\\\\\.\\PhysicalDrive([0-9]{1,3})$`)
var volume = regexp.MustCompile(`^[A-WYZ]:$`)

func ioctl(f *os.File, op uint32, n uint32) ([]byte, error) {
	b := make([]byte, n)
	var count uint32
	err := windows.DeviceIoControl(windows.Handle(f.Fd()), op, nil, 0, &b[0], n, &count, nil)
	if err != nil {
		return nil, err
	}
	return b[:count], nil
}
func openDevice(device string) (*os.File, int64, int64, error) {
	key, e := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\MiniNT`, registry.READ)
	if e != nil {
		return nil, 0, 0, errors.New("restore requires Windows PE")
	}
	key.Close()
	if !physical.MatchString(device) && !regexp.MustCompile(`^\\\\\.\\[A-WYZ]:$`).MatchString(device) {
		return nil, 0, 0, errGeometry
	}
	f, e := os.OpenFile(device, os.O_RDWR, 0)
	if e != nil {
		return nil, 0, 0, e
	}
	if !physical.MatchString(device) {
		for _, op := range []uint32{0x90018, 0x90020} {
			if _, e = ioctl(f, op, 4); e != nil {
				f.Close()
				return nil, 0, 0, e
			}
		}
	}
	geometry, err := ioctl(f, 0x70000, 128) // IOCTL_DISK_GET_DRIVE_GEOMETRY
	length, e := ioctl(f, 0x7405c, 8)       // IOCTL_DISK_GET_LENGTH_INFO
	if err != nil || e != nil || len(geometry) < 24 || len(length) < 8 {
		f.Close()
		return nil, 0, 0, errGeometry
	}
	return f, int64(le.Uint64(length)), int64(le.Uint32(geometry[20:])), nil
}

// Keep the pre-DISM hive read-only. Protect the file from inherited write
// grants, then hold a handle denying write and delete sharing until verified.
func protectBackup(path string) (*os.File, error) {
	sd, e := windows.SecurityDescriptorFromString("D:P(D;;0x10116;;;WD)(A;;FR;;;SY)(A;;FR;;;BA)(A;;FR;;;OW)")
	if e != nil {
		return nil, e
	}
	dacl, _, e := sd.DACL()
	if e != nil {
		return nil, e
	}
	if e = windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); e != nil {
		return nil, e
	}
	name, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return nil, e
	}
	h, e := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if e != nil {
		return nil, e
	}
	return os.NewFile(uintptr(h), path), nil
}

func (s *session) universal(m manifest) error {
	opt := m.Settings
	disk := physical.FindStringSubmatch(opt.Device)
	if !volume.MatchString(opt.Windows) || len(disk) != 2 {
		return errGeometry
	}
	number, _ := strconv.Atoi(disk[1])
	target, e := os.OpenFile(opt.Device, os.O_RDWR, 0)
	if e != nil {
		return e
	}
	_, e = ioctl(target, 0x70140, 4) // IOCTL_DISK_UPDATE_PROPERTIES
	target.Close()
	if e != nil {
		return e
	}
	f, e := os.Open(`\\.\` + opt.Windows)
	if e != nil {
		return e
	}
	raw, e := ioctl(f, 0x560000, 128) // IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS
	f.Close()
	if e != nil || len(raw) < 32 || le.Uint32(raw) != 1 || int(le.Uint32(raw[8:])) != number {
		return errGeometry
	}
	dir, e := os.MkdirTemp("", "drivers-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(dir)
	for id, digest := range opt.Drivers {
		if !regexp.MustCompile("^[a-f0-9-]{36}$").MatchString(id) {
			return errors.New("invalid driver id")
		}
		resp, e := s.fetch("driver/?id="+id, "", nil, 128<<20)
		if e != nil {
			return e
		}
		if resp.code != 200 || len(resp.body) > 128<<20 {
			return errors.New("driver download failed")
		}
		path := filepath.Join(dir, id)
		if e = os.Mkdir(path, 0700); e != nil {
			return e
		}
		if e = unpackPackage(path, resp.body, digest); e != nil {
			return e
		}
	}
	hive := opt.Windows + `\Windows\System32\config\SYSTEM`
	return serviceHive(hive, opt.Services, func() error {
		if len(opt.Drivers) == 0 {
			return nil
		}
		cmd := exec.Command(`X:\Windows\System32\dism.exe`, `/Image:`+opt.Windows+`\`, "/Add-Driver", "/Driver:"+dir, "/Recurse")
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		return cmd.Run()
	})
}
