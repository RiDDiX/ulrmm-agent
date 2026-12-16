// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

type macSnapshots struct{ apfsOps }

func init()                                                     { snapshotProvider = macSnapshots{apfsOps{macSnapshot, captureCommand}} }
func (p macSnapshots) Reap(ctx context.Context, a *Agent) error { return reapRecords(ctx, a, p.drop) }

// Darwin fs_snapshot(op, dirfd, name1, name2, data, flags).
func macSnapshot(root, name string, create bool) error {
	dir, e := os.Open(root)
	if e != nil {
		return e
	}
	defer dir.Close()
	str, e := unix.BytePtrFromString(name)
	if e != nil {
		return e
	}
	op := uintptr(2)
	if create {
		op = 1
	}
	_, _, errno := unix.Syscall6(unix.SYS_FS_SNAPSHOT, op, dir.Fd(), uintptr(unsafe.Pointer(str)), 0, 0, 0)
	runtime.KeepAlive(str)
	if errno != 0 {
		return errno
	}
	return nil
}
func macMeta(file string, info fs.FileInfo, h *tar.Header) (string, error) {
	st := info.Sys().(*syscall.Stat_t)
	h.AccessTime = time.Unix(st.Atimespec.Sec, st.Atimespec.Nsec)
	h.ChangeTime = time.Unix(st.Ctimespec.Sec, st.Ctimespec.Nsec)
	h.PAXRecords = map[string]string{"ULRMM.birth": fmt.Sprint(st.Birthtimespec.Sec, ".", st.Birthtimespec.Nsec)}
	n, err := unix.Llistxattr(file, nil)
	if err != nil {
		return "", err
	}
	names := make([]byte, n)
	if n > 0 {
		if _, err = unix.Llistxattr(file, names); err != nil {
			return "", err
		}
	}
	for _, name := range strings.Split(string(names), "\x00") {
		if name == "" {
			continue
		}
		n, e := unix.Lgetxattr(file, name, nil)
		if e != nil {
			return "", e
		}
		if n > 512<<10 {
			return "", errors.New("extended attribute exceeds PAX record limit")
		}
		b := make([]byte, n)
		if n > 0 {
			if _, e = unix.Lgetxattr(file, name, b); e != nil {
				return "", e
			}
		}
		h.PAXRecords["SCHILY.xattr."+name] = string(b)
	}
	if st.Nlink > 1 {
		return fmt.Sprintf("%d:%d", st.Dev, st.Ino), nil
	}
	return "", nil
}
func (p macSnapshots) Snapshot(ctx context.Context, r *imagingRun, o captureOptions) (*captureView, error) {
	v := newView(o)
	v.metrics.Engine = "apfs"
	err := tccAccess(func(name string) error {
		f, e := os.Open(name)
		if e != nil {
			return e
		}
		return f.Close()
	})
	if err != nil {
		return v, err
	}
	if o.Mode != "files" {
		dev := strings.TrimPrefix(o.Source, "/dev/")
		if !(o.Mode == "disk" && macWholeDisk.MatchString(dev) || o.Mode == "partition" && macPartition.MatchString(dev)) {
			return v, errors.New("invalid diskutil device identifier")
		}
		info, e := macImagingDiskInfo(ctx, dev)
		if e != nil {
			return v, e
		}
		var list struct{ AllDisks []string }
		if e = macImagingPlist(ctx, &list, "/usr/sbin/diskutil", "list", "-plist", dev); e != nil {
			return v, e
		}
		if len(list.AllDisks) == 0 {
			return v, errors.New("cannot establish offline disk state")
		}
		for _, id := range list.AllDisks {
			part, err := macImagingDiskInfo(ctx, id)
			if err != nil {
				return v, err
			}
			if part.MountPoint != "" {
				return v, errors.New("unmount the disk before raw capture or use APFS files")
			}
			if part.APFSContainerReference != "" {
				container, e := macImagingContainer(ctx, part.APFSContainerReference)
				if e != nil {
					return v, e
				}
				for _, vol := range container.Volumes {
					d, e := macImagingDiskInfo(ctx, vol.DeviceIdentifier)
					if e != nil || d.MountPoint != "" {
						return v, errors.New("APFS container is active")
					}
				}
			}
		}
		f, e := os.Open("/dev/" + dev)
		if e != nil {
			return v, e
		}
		v.onClose(f.Close)
		v.metrics.Engine = "offline"
		v.layout["device"] = info
		v.layout["size"], v.layout["sector_size"] = info.TotalSize, info.DeviceBlockSize
		if o.Mode == "disk" {
			if _, e = diskLayout(f, info.TotalSize, int64(info.DeviceBlockSize), v.layout); e != nil {
				return v, e
			}
		}
		v.Reader = &bitmapStream{disk: f, size: info.TotalSize, run: r}
		return v, nil
	}
	file, e := filepath.EvalSymlinks(o.Source)
	if e != nil || !filepath.IsAbs(file) {
		return v, errors.New("select an absolute APFS path")
	}
	var st unix.Statfs_t
	if e = unix.Statfs(file, &st); e != nil {
		return v, e
	}
	root := unix.ByteSliceToString(st.Mntonname[:])
	if unix.ByteSliceToString(st.Fstypename[:]) != "apfs" {
		return v, errors.New("local snapshot requires APFS")
	}
	rel, e := filepath.Rel(root, file)
	if root == "/System/Volumes/Data" && !filepath.IsLocal(rel) {
		rel = strings.TrimPrefix(file, "/")
	}
	if e != nil || !filepath.IsLocal(rel) {
		return v, errors.New("path outside APFS volume")
	}
	mount, e := p.mount(ctx, r.a, v, root)
	if e != nil {
		return v, e
	}
	v.layout["mount"] = root
	v.archive(ctx, filepath.Join(mount, rel), o, macMeta)
	return v, nil
}
