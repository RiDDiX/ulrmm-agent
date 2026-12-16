// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func openDevice(device string) (*os.File, int64, int64, error) {
	if filepath.Dir(device) != "/dev" || filepath.Clean(device) != device {
		return nil, 0, 0, errGeometry
	}
	st, e := os.Lstat(device)
	if e != nil || st.Mode()&(os.ModeDevice|os.ModeCharDevice) != os.ModeDevice {
		return nil, 0, 0, errors.New("select an unmounted block device")
	}
	f, e := os.OpenFile(device, os.O_RDWR|unix.O_EXCL|unix.O_NOFOLLOW, 0)
	if e != nil {
		return nil, 0, 0, e
	}
	var stat unix.Stat_t
	if e = unix.Fstat(int(f.Fd()), &stat); e != nil {
		f.Close()
		return nil, 0, 0, e
	}
	base := fmt.Sprintf("/sys/dev/block/%d:%d", unix.Major(uint64(stat.Rdev)), unix.Minor(uint64(stat.Rdev)))
	raw, e := os.ReadFile(base + "/size")
	count, parse := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	sector, ioctl := unix.IoctlGetInt(int(f.Fd()), unix.BLKSSZGET)
	if e != nil || parse != nil || ioctl != nil || count <= 0 || count > 1<<54-1 {
		f.Close()
		return nil, 0, 0, errGeometry
	}
	return f, count * 512, int64(sector), nil
}

var ref = regexp.MustCompile(`^((?:PART)?UUID=)([a-zA-Z0-9-]+)$`)
var field = regexp.MustCompile(`\S+`)

func fixLinux(root string, mapping map[string]string) error {
	r, e := os.OpenRoot(root)
	if e != nil {
		return e
	}
	defer r.Close()
	for _, path := range []string{"etc/fstab", "etc/crypttab", "etc/initramfs-tools/modules"} {
		modules := strings.HasSuffix(path, "/modules")
		info, e := r.Lstat(path)
		if os.IsNotExist(e) && path == "etc/crypttab" {
			continue
		}
		mode := os.FileMode(0644)
		var raw []byte
		if e == nil {
			if !info.Mode().IsRegular() || info.Size() > 4<<20 {
				return errors.New("unsafe offline configuration")
			}
			mode = info.Mode().Perm()
			raw, e = r.ReadFile(path)
		}
		if e != nil && !(modules && os.IsNotExist(e)) {
			return e
		}
		lines := strings.Split(string(raw), "\n")
		if modules {
			if e = r.MkdirAll(filepath.Dir(path), 0755); e != nil {
				return e
			}
			for _, driver := range []string{"virtio_pci", "virtio_blk", "virtio_scsi", "nvme", "ahci"} {
				found := false
				for _, line := range lines {
					if strings.TrimSpace(line) == driver {
						found = true
						break
					}
				}
				if !found {
					lines = append(lines, driver)
				}
			}
			if lines[len(lines)-1] != "" {
				lines = append(lines, "")
			}
		} else {
			index := 0
			if path == "etc/crypttab" {
				index = 1
			}
			for i, line := range lines {
				data, _, _ := strings.Cut(line, "#")
				fields := field.FindAllStringIndex(data, index+1)
				if len(fields) <= index {
					continue
				}
				bounds := fields[index]
				match := ref.FindStringSubmatch(line[bounds[0]:bounds[1]])
				if len(match) == 3 && mapping[match[2]] != "" {
					next := match[1] + mapping[match[2]]
					if !ref.MatchString(next) {
						return errors.New("bad filesystem identifier")
					}
					lines[i] = line[:bounds[0]] + next + line[bounds[1]:]
				}
			}
		}
		updated := strings.Join(lines, "\n")
		if updated == string(raw) {
			continue
		}
		tmp := path + ".ulrmm-new"
		f, e := r.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		_, e = f.WriteString(updated)
		e = errors.Join(e, f.Sync())
		if e == nil {
			e = r.Rename(tmp, path)
		}
		if e != nil {
			f.Close()
			r.Remove(tmp)
			return e
		}
		if e = errors.Join(f.Chmod(mode), f.Sync(), f.Close()); e != nil {
			return e
		}
	}
	return nil
}

func part(device string, index int) string {
	if index == 0 {
		return device
	}
	if last := device[len(device)-1]; last >= '0' && last <= '9' {
		device += "p"
	}
	return device + strconv.Itoa(index)
}
func mountGuest(device, dir, typ string) error {
	for i := 0; i < 20; i++ {
		if info, e := os.Lstat(device); e == nil && info.Mode()&os.ModeDevice != 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	return unix.Mount(device, dir, typ, unix.MS_NOSUID|unix.MS_NODEV, "")
}

func repairBoot(root, device, firmware string) error {
	run := func(name string, args ...string) error {
		cmd := exec.Command("chroot", append([]string{root, name}, args...)...)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "LC_ALL=C"}
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		return cmd.Run()
	}
	if _, e := os.Stat(root + "/usr/sbin/update-initramfs"); e == nil {
		if e = run("update-initramfs", "-u", "-k", "all"); e != nil {
			return e
		}
	} else if e = run("dracut", "--regenerate-all", "--force", "--add-drivers", "virtio_pci virtio_blk virtio_scsi nvme ahci"); e != nil {
		return e
	}
	if firmware == "uefi" {
		if e := run("grub-install", "--target=x86_64-efi", "--efi-directory=/boot/efi", "--removable", "--no-nvram"); e != nil {
			return e
		}
		if st, e := os.Stat(root + "/boot/efi/EFI/BOOT/BOOTX64.EFI"); e != nil || st.Size() == 0 {
			return errors.New("EFI fallback missing")
		}
	} else if e := run("grub-install", "--target=i386-pc", device); e != nil {
		return e
	}
	return run("grub-mkconfig", "-o", "/boot/grub/grub.cfg")
}
func unmountGuest(path string) error {
	err := unix.Unmount(path, 0)
	if errors.Is(err, unix.EBUSY) {
		return unix.Unmount(path, unix.MNT_DETACH)
	}
	return err
}

func (s *session) universal(m manifest) (result error) {
	o := m.Settings
	if _, e := os.Stat("/run/ulrmm-live"); e != nil {
		return errors.New("boot repair requires the recovery environment")
	}
	if o.Root < 1 || (m.Firmware == "uefi" && (o.EFI < 1 || o.EFI == o.Root)) {
		return errors.New("provide root and EFI partition numbers")
	}
	disk, e := os.OpenFile(o.Device, os.O_RDWR, 0)
	if e != nil {
		return e
	}
	e = unix.IoctlSetInt(int(disk.Fd()), unix.BLKRRPART, 0)
	disk.Close()
	if e != nil {
		return e
	}
	private, e := os.MkdirTemp("", "offline-")
	if e != nil {
		return e
	}
	// A mounted root may be world-readable. Keep its parent private.
	defer func() { result = errors.Join(result, os.Remove(private)) }()
	root := filepath.Join(private, "root")
	if e = os.Mkdir(root, 0700); e != nil {
		return e
	}
	defer func() { result = errors.Join(result, os.Remove(root)) }()
	for _, typ := range []string{"ext4", "xfs", "btrfs"} {
		e = mountGuest(part(o.Device, o.Root), root, typ)
		if e == nil {
			break
		}
	}
	if e != nil {
		return e
	}
	defer func() { result = errors.Join(result, unmountGuest(root)) }()
	if e = fixLinux(root, o.Mapping); e != nil {
		return e
	}
	for _, dir := range []string{"/dev", "/sys", "/proc", "/boot", "/boot/efi"} {
		if dir == "/boot/efi" && m.Firmware != "uefi" {
			continue
		}
		path := root + dir
		if pi, err := os.Lstat(path); err != nil || !pi.IsDir() {
			return fmt.Errorf("missing offline directory %s", dir)
		}
		if dir == "/boot" {
			continue
		}
		if dir == "/boot/efi" {
			e = mountGuest(part(o.Device, o.EFI), path, "vfat")
		} else {
			e = unix.Mount(dir, path, "", unix.MS_BIND, "")
		}
		if e != nil {
			return e
		}
		defer func() { result = errors.Join(result, unmountGuest(path)) }()
	}
	return repairBoot(root, o.Device, m.Firmware)
}
