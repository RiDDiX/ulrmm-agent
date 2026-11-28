// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build windows

package agent

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	fsctlGetNTFSVolumeData      = 0x00090064
	fsctlGetVolumeBitmap        = 0x0009006F
	fsctlGetRetrievalPointers   = 0x00090073
	fsctlAllowExtendedDASDIO    = 0x00090083
	ioctlDiskGetLengthInfo      = 0x0007405C
	ioctlVolumeGetDiskExtents   = 0x00560000
	ioctlDiskGetDriveGeometryEx = 0x000700A0
	ioctlDiskGetDriveLayoutEx   = 0x00070050
	vssFileReadAttributes       = 0x80
	vssWalkBuffer               = 64 << 10
)

// vssOpen opens a disk, volume or shadow device for unbuffered reads.
func vssOpen(path string) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_NO_BUFFERING, 0)
}

func vssIoctl(h windows.Handle, code uint32, in []byte, size int) ([]byte, error) {
	out := make([]byte, max(size, 1))
	var n uint32
	var ip *byte
	if len(in) > 0 {
		ip = &in[0]
	}
	err := windows.DeviceIoControl(h, code, ip, uint32(len(in)), &out[0], uint32(size), &n, nil)
	return out[:n], err
}

// vssAlloc gives n bytes of page-aligned memory outside the Go heap, as
// unbuffered reads need, and the function that frees them.
func vssAlloc(n int64) ([]byte, func(), error) {
	addr, err := windows.VirtualAlloc(0, uintptr(n), windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	if err != nil {
		return nil, nil, fmt.Errorf("allocating %d bytes failed: %v", n, err)
	}
	b := unsafe.Slice((*byte)(*(*unsafe.Pointer)(unsafe.Pointer(&addr))), n)
	return b, func() { windows.VirtualFree(addr, 0, windows.MEM_RELEASE) }, nil
}

// vssDevice reads a member from a device: a shadow device, or a disk from
// the partition offset base.
type vssDevice struct {
	h      windows.Handle
	base   int64
	length int64
	sector int64
	name   string
	shadow bool
	round  []byte
	free   func()
}

// ReadAt reads p, which must be sector-aligned memory; a length that is no
// sector multiple is read rounded up and trimmed.
func (d *vssDevice) ReadAt(p []byte, off int64) (int, error) {
	n := int64(len(p))
	if off < 0 || off+n > d.length {
		return 0, fmt.Errorf("Reading %s beyond its end at %d.", d.name, off)
	}
	buf := p
	if n%d.sector != 0 {
		if d.round == nil {
			var err error
			if d.round, d.free, err = vssAlloc(imagingBlock); err != nil {
				return 0, err
			}
		}
		buf = d.round[:(n+d.sector-1)/d.sector*d.sector]
	}
	for done := 0; done < len(buf); {
		var ov windows.Overlapped
		at := d.base + off + int64(done)
		ov.Offset, ov.OffsetHigh = uint32(at), uint32(at>>32)
		var got uint32
		if err := windows.ReadFile(d.h, buf[done:], &got, &ov); err != nil {
			return 0, vssReadError(d.name, d.shadow, at, err)
		}
		if got == 0 {
			return 0, vssReadError(d.name, d.shadow, at, windows.ERROR_HANDLE_EOF)
		}
		done += int(got)
	}
	if len(buf) != len(p) {
		copy(p, buf)
	}
	return len(p), nil
}

func (d *vssDevice) Close() {
	if d.free != nil {
		d.free()
	}
	if d.h != 0 && d.h != windows.InvalidHandle {
		windows.CloseHandle(d.h)
	}
}

// vssOpenShadow opens a shadow device: extended DASD I/O at once, so the
// sectors after the file system read, and its length must be the partition's.
func vssOpenShadow(device, name string, length, sector int64) (*vssDevice, error) {
	h, err := vssOpen(device)
	if err != nil {
		var code syscall.Errno
		if errors.As(err, &code) && vssLost(uint32(code)) {
			return nil, errors.New(vssLostText(name))
		}
		return nil, fmt.Errorf("Opening the snapshot of %s failed: %v.", name, err)
	}
	d := &vssDevice{h: h, length: length, sector: sector, name: name, shadow: true}
	if _, err := vssIoctl(h, fsctlAllowExtendedDASDIO, nil, 0); err != nil {
		d.Close()
		return nil, fmt.Errorf("Extended reads on the snapshot of %s failed: %v.", name, err)
	}
	// never IOCTL_DISK_GET_PARTITION_INFO_EX: a shadow device refuses it
	b, err := vssIoctl(h, ioctlDiskGetLengthInfo, nil, 8)
	if err != nil || len(b) < 8 || int64(binary.LittleEndian.Uint64(b)) != length {
		d.Close()
		return nil, fmt.Errorf("The snapshot of %s is shorter than its partition.", name)
	}
	return d, nil
}

// vssMaskOf builds the kept clusters of an NTFS shadow device from its own
// volume data and bitmap, without the paging files when exclude is set; it
// also gives the bitmap as the snapshot has it.
func vssMaskOf(d *vssDevice, device string, exclude bool, stats *vssVolumeStats, logf func(string, ...any)) (*vssMask, []byte, error) {
	v, err := vssIoctl(d.h, fsctlGetNTFSVolumeData, nil, 512)
	if err != nil || len(v) < 96 {
		return nil, nil, fmt.Errorf("The NTFS volume data of the snapshot of %s cannot be read: %v.", d.name, err)
	}
	le := binary.LittleEndian
	clusters, cluster := int64(le.Uint64(v[16:])), int64(le.Uint32(v[44:]))
	bitmap, total, err := vssBitmap(d.h)
	if err != nil {
		return nil, nil, fmt.Errorf("The volume bitmap of the snapshot of %s cannot be read: %v.", d.name, err)
	}
	if total != clusters {
		return nil, nil, fmt.Errorf("The volume bitmap of the snapshot of %s covers %d clusters, its volume data %d.", d.name, total, clusters)
	}
	m, err := newVSSMask(bitmap, clusters, cluster, d.length)
	if err != nil {
		return nil, nil, fmt.Errorf("The snapshot of %s: %v.", d.name, err)
	}
	stats.Bitmap = true
	if !exclude {
		return m, bitmap, nil
	}
	var kept []string
	for _, file := range vssPagingFiles {
		runs, found, err := vssFileRuns(device + `\` + file)
		if errors.Is(err, errVSSNotPlain) {
			kept = append(kept, file)
			continue
		}
		if err != nil {
			return nil, nil, fmt.Errorf("The extents of %s on the snapshot of %s cannot be read: %v.", file, d.name, err)
		}
		if found {
			stats.Paging = append(stats.Paging, vssPaging{file, m.exclude(runs)})
		}
	}
	if len(kept) > 0 {
		logf("%s on the snapshot of %s is a link or a directory and is not left out of the image.", strings.Join(kept, ", "), d.name)
	}
	return m, bitmap, nil
}

// vssWalkReader reads a shadow device on a second, buffered handle for the
// file table walk: any offset, through a page-aligned buffer, as raw volume
// reads need.
type vssWalkReader struct {
	dev  *vssDevice
	buf  []byte
	free func()
}

func vssOpenWalk(device, name string, length, sector int64) (*vssWalkReader, error) {
	p, err := windows.UTF16PtrFromString(device)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		var code syscall.Errno
		if errors.As(err, &code) && vssLost(uint32(code)) {
			return nil, errors.New(vssLostText(name))
		}
		return nil, fmt.Errorf("Opening the snapshot of %s for its file table failed: %v.", name, err)
	}
	buf, free, err := vssAlloc(vssWalkBuffer)
	if err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return &vssWalkReader{dev: &vssDevice{h: h, length: length, sector: sector, name: name, shadow: true}, buf: buf, free: free}, nil
}

func (r *vssWalkReader) ReadAt(p []byte, off int64) (int, error) {
	s, end := r.dev.sector, off+int64(len(p))
	if off < 0 || end > r.dev.length {
		return 0, fmt.Errorf("Reading %s beyond its end at %d.", r.dev.name, off)
	}
	for done := 0; done < len(p); {
		at := off + int64(done)
		start := at / s * s
		stop := (end + s - 1) / s * s
		if limit := start + int64(len(r.buf)); stop > limit {
			stop = limit
		}
		if _, err := r.dev.ReadAt(r.buf[:stop-start], start); err != nil {
			return done, err
		}
		done += copy(p[done:], r.buf[at-start:stop-start])
	}
	return len(p), nil
}

func (r *vssWalkReader) Close() {
	r.dev.Close()
	r.free()
}

// vssSnapshotFile opens a file of a shadow device by its path from the root.
func vssSnapshotFile(device string) func(string) (io.ReadCloser, error) {
	return func(path string) (io.ReadCloser, error) {
		p, err := windows.UTF16PtrFromString(device + `\` + path)
		if err != nil {
			return nil, err
		}
		h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_SEQUENTIAL_SCAN, 0)
		if err != nil {
			return nil, err
		}
		return os.NewFile(uintptr(h), path), nil
	}
}

// vssBitmap is the whole allocation bitmap of a volume and its length in clusters.
func vssBitmap(h windows.Handle) ([]byte, int64, error) {
	out := make([]byte, 16+(4<<20))
	return vssBitmapOf(func(start int64) ([]byte, bool, error) {
		in := binary.LittleEndian.AppendUint64(nil, uint64(start))
		var n uint32
		err := windows.DeviceIoControl(h, fsctlGetVolumeBitmap, &in[0], 8, &out[0], uint32(len(out)), &n, nil)
		if err != nil && err != windows.ERROR_MORE_DATA {
			return nil, false, err
		}
		return out[:n], err != nil, nil
	})
}

// errVSSNotPlain: the name is a link or a directory, so its clusters are kept.
var errVSSNotPlain = errors.New("not a plain file")

// vssFileRuns gives the runs [lcn, clusters] of a file on a shadow device;
// found is false when the file does not exist there. The name itself is
// opened, never the target of a link.
func vssFileRuns(path string) (runs [][2]int64, found bool, err error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, false, err
	}
	h, err := windows.CreateFile(p, vssFileReadAttributes, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err == windows.ERROR_FILE_NOT_FOUND || err == windows.ERROR_PATH_NOT_FOUND {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return nil, true, err
	}
	if !vssPagingPlain(info.FileAttributes, info.NumberOfLinks) {
		return nil, false, errVSSNotPlain
	}
	out := make([]byte, 16+16*1024)
	runs, err = vssRunsOf(func(vcn int64) ([]byte, bool, error) {
		in := binary.LittleEndian.AppendUint64(nil, uint64(vcn))
		var n uint32
		err := windows.DeviceIoControl(h, fsctlGetRetrievalPointers, &in[0], 8, &out[0], uint32(len(out)), &n, nil)
		switch {
		case err == windows.ERROR_HANDLE_EOF:
			// resident or empty: no clusters
			return nil, false, nil
		case err != nil && err != windows.ERROR_MORE_DATA:
			return nil, false, err
		}
		return out[:n], err != nil, nil
	})
	return runs, true, err
}
