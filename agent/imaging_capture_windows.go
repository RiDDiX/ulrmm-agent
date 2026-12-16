// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"archive/tar"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type windowsSnapshots struct{}

func init()                                                 { snapshotProvider = windowsSnapshots{} }
func (windowsSnapshots) Reap(context.Context, *Agent) error { return nil } // VSS_CTX_BACKUP sets are auto-released.

func windowsMeta(file string, info fs.FileInfo, h *tar.Header) (string, error) {
	path, e := windows.UTF16PtrFromString(file)
	if e != nil {
		return "", e
	}
	handle, e := windows.CreateFile(path, windows.READ_CONTROL|vssFileReadAttributes, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if e != nil {
		return "", e
	}
	defer windows.CloseHandle(handle)
	var stat windows.ByHandleFileInformation
	if e = windows.GetFileInformationByHandle(handle, &stat); e != nil {
		return "", e
	}
	sd, e := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if e != nil {
		return "", e
	}
	h.AccessTime = time.Unix(0, stat.LastAccessTime.Nanoseconds())
	h.PAXRecords = map[string]string{
		"ULRMM.security":   base64.StdEncoding.EncodeToString(unsafe.Slice((*byte)(unsafe.Pointer(sd)), sd.Length())),
		"ULRMM.attributes": fmt.Sprint(stat.FileAttributes), "ULRMM.creation": fmt.Sprint(stat.CreationTime.Nanoseconds())}
	if stat.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		data, e := vssIoctl(handle, windows.FSCTL_GET_REPARSE_POINT, nil, 16384)
		if e != nil {
			return "", e
		}
		h.PAXRecords["ULRMM.reparse"] = base64.StdEncoding.EncodeToString(data)
	}
	if stat.NumberOfLinks > 1 {
		return fmt.Sprintf("%d:%d:%d", stat.VolumeSerialNumber, stat.FileIndexHigh, stat.FileIndexLow), nil
	}
	return "", nil
}

func bitLockerInventory(ctx context.Context) (map[string]bitLockerState, error) {
	// LockStatus is a method result, not a Win32_EncryptableVolume property.
	const script = `$ErrorActionPreference='Stop'
 $r=@(Get-CimInstance -Namespace root/CIMV2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume | ForEach-Object {
 $s=Invoke-CimMethod -InputObject $_ -MethodName GetLockStatus
 if ($s.ReturnValue -ne 0) {throw 'Cannot determine BitLocker lock status'}
 [pscustomobject]@{ID=$_.DeviceID;Lock=$s.LockStatus;Conversion=$_.ConversionStatus;Method=$_.EncryptionMethod}
 })
 ConvertTo-Json -Compress -InputObject $r`
	out, e := captureCommand(ctx, filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", script)
	if e != nil {
		return nil, e
	}
	var rows []struct {
		ID                       string
		Lock, Conversion, Method uint32
	}
	if e = json.Unmarshal([]byte(out), &rows); e != nil {
		return nil, e
	}
	result := map[string]bitLockerState{}
	for _, row := range rows {
		state, e := parseBitLocker(row.Lock, row.Conversion, row.Method)
		if e != nil {
			return nil, e
		}
		result[strings.ToLower(row.ID)] = state
	}
	return result, nil
}

var shadowFile = regexp.MustCompile(`(?i)^\{[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\}\{3808876b-c176-4e48-b7ae-04046e6cc752\}$`)

func skipShadowStorage(device string, mask *vssMask) error {
	dir := device + "\\System Volume Information"
	files, e := os.ReadDir(dir)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	for _, f := range files {
		if !shadowFile.MatchString(f.Name()) {
			continue
		}
		runs, ok, e := vssFileRuns(filepath.Join(dir, f.Name()))
		if e != nil {
			return e
		}
		if ok {
			mask.exclude(runs)
		}
	}
	return nil
}

type shadowReader struct {
	disk *vssDevice
	mask *vssMask
	buf  []byte
	run  *imagingRun
	pos  int64
}

func (s *shadowReader) Read(b []byte) (int, error) {
	if s.pos >= s.disk.length {
		return 0, io.EOF
	}
	n := min(len(b), len(s.buf))
	if int64(n) > s.disk.length-s.pos {
		n = int(s.disk.length - s.pos)
	}
	if s.mask != nil && s.pos%s.mask.cluster == 0 && int64(n)%s.mask.cluster == 0 && !s.mask.needed(s.pos, int64(n)) {
		clear(b[:n])
		if n == imagingBlock {
			s.run.skipped.Add(1)
		}
	} else {
		if _, e := s.disk.ReadAt(s.buf[:n], s.pos); e != nil {
			return 0, e
		}
		if s.mask != nil {
			// Disk partitions can begin in the middle of a 2 MiB stream block.
			for i := int64(0); i < int64(n) && s.pos+i < s.mask.covered; {
				c := (s.pos + i) / s.mask.cluster
				end := (c+1)*s.mask.cluster - s.pos
				if end > int64(n) {
					end = int64(n)
				}
				if !s.mask.kept(c) {
					clear(s.buf[i:end])
				}
				i = end
			}
		}
		copy(b, s.buf[:n])
	}
	s.pos += int64(n)
	return n, nil
}

type rawDrive struct{ device *vssDevice }

func (d rawDrive) ReadAt(b []byte, off int64) (int, error) {
	data, e := vssReadAll(d.device, off, int64(len(b)))
	if e != nil {
		return 0, e
	}
	return copy(b, data), nil
}
func openPhysical(v *captureView, d *vssDisk) (rawDrive, error) {
	name := vssDrive(d.Number)
	h, e := vssOpen(name)
	if e != nil {
		return rawDrive{}, e
	}
	// STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR from StorageAccessAlignmentProperty.
	if alignment, err := vssIoctl(h, 0x2d1400, []byte{6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 32); err == nil && len(alignment) >= 28 {
		physical := binary.LittleEndian.Uint32(alignment[20:])
		if physical >= uint32(d.SectorSize) {
			v.layout["physical_sector_size"] = physical
		}
	}
	dev := &vssDevice{h: h, length: d.Size, sector: d.SectorSize, name: name}
	v.onClose(func() error { dev.Close(); return nil })
	return rawDrive{dev}, nil
}

func startVSS(ctx context.Context, r *imagingRun, v *captureView, o captureOptions, volumes []vssVolume) (map[string]string, error) {
	runtime.LockOSThread()
	v.onClose(func() error { runtime.UnlockOSThread(); return nil })
	release, e := vssCOMInit()
	if e != nil {
		return nil, e
	}
	v.onClose(func() error { release(); return nil })
	full := o.Mode != "files"
	req, e := requestVSS(ctx.Done(), r.logf, full)
	if e != nil {
		return nil, e
	}
	flow := &writerFlow{strict: o.WriterPolicy != "warn_and_continue", view: v, included: map[string]bool{}, warn: func(s string) { r.warn("vss", s) }}
	op := &nativeVSS{r: req, flow: flow, volumes: volumes, ids: map[string]windows.GUID{}, full: full}
	for _, vol := range volumes {
		op.ids[vol.ID] = windows.GUID{}
	}
	v.onClose(op.close)
	v.metrics.Engine = "vss"
	if e = flow.start(op); e != nil {
		return nil, e
	}
	paths := map[string]string{}
	for id, snap := range op.ids {
		path, hr := req.device(snap)
		if hr != 0 {
			return nil, vssFailed("GetSnapshotProperties", hr)
		}
		paths[id] = path
	}
	return paths, nil
}

func (windowsSnapshots) Snapshot(ctx context.Context, r *imagingRun, o captureOptions) (*captureView, error) {
	v := newView(o)
	inventory := vssInventory()
	statuses, err := bitLockerInventory(ctx)
	if err != nil {
		r.warn("vss", "BitLocker status provider unavailable. Locked or encrypted sources without a confirmed state cannot be captured.")
	}
	var number uint64
	var id string
	if o.Mode == "disk" {
		number, err = strconv.ParseUint(strings.TrimPrefix(strings.ToLower(o.Source), "\\\\.\\physicaldrive"), 10, 32)
		if err != nil {
			return v, errors.New("select a physical drive number")
		}
	} else {
		source := o.Source
		if len(source) == 2 && source[1] == ':' {
			source += "\\"
		}
		if !filepath.IsAbs(source) || strings.HasPrefix(source, "\\\\") && !strings.HasPrefix(source, "\\\\?\\Volume{") {
			return v, errors.New("select a local drive or absolute path")
		}
		id = vssVolumeOf(source)
		if id == "" {
			return v, errors.New("cannot identify the Windows source volume")
		}
	}
	var selected, shadows []vssVolume
	for _, vol := range inventory.Volumes {
		match := id != "" && strings.EqualFold(id, vol.ID)
		if id == "" {
			for _, part := range vol.Extents {
				if part.Disk == uint32(number) {
					match = true
				}
			}
		}
		if !match {
			continue
		}
		if len(vol.Extents) != 1 {
			return v, errors.New("spanned volume capture requires an offline disk")
		}
		if id != "" {
			number = uint64(vol.Extents[0].Disk)
		}
		status, known := statuses[strings.ToLower(vol.ID)]
		if vol.BitLocker && !known {
			return v, errors.New("BitLocker status unavailable")
		}
		if known {
			v.layout["bitlocker:"+vol.ID] = status
		}
		if ptr, e := windows.UTF16PtrFromString(vol.ID); e == nil {
			var label [261]uint16
			var serial uint32
			if windows.GetVolumeInformation(ptr, &label[0], uint32(len(label)), &serial, nil, nil, nil, 0) == nil {
				v.layout["filesystem:"+vol.ID] = map[string]any{"serial": fmt.Sprintf("%08x", serial), "label": windows.UTF16ToString(label[:])}
			}
		}
		if status.Locked && o.Encryption != "raw_encrypted" {
			return v, errors.New("BitLocker is locked. Unlock it or choose raw_encrypted")
		}
		if o.Encryption == "raw_encrypted" && status.Encrypted && !status.Locked {
			return v, errors.New("lock the volume before a raw ciphertext capture")
		}
		selected = append(selected, vol)
		if !status.Locked && (vol.Mount != "" || strings.EqualFold(vol.FS, "NTFS") || strings.EqualFold(vol.FS, "ReFS")) {
			shadows = append(shadows, vol)
		}
	}
	disk := inventory.disk(uint32(number))
	if disk == nil || len(selected) == 0 {
		return v, errors.New("Windows disk or volume unavailable")
	}
	sort.Slice(selected, func(i, j int) bool { return selected[i].Extents[0].Offset < selected[j].Extents[0].Offset })
	v.layout["volumes"] = selected
	paths := map[string]string{}
	v.metrics.Engine = "raw"
	if len(shadows) > 0 {
		paths, err = startVSS(ctx, r, v, o, shadows)
		if err != nil {
			return v, err
		}
	}
	if o.Mode == "files" {
		dev := paths[selected[0].ID]
		if dev == "" {
			return v, errors.New("VSS is required for file capture")
		}
		ptr, e := windows.UTF16PtrFromString(o.Source)
		if e != nil {
			return v, e
		}
		root := make([]uint16, 32768)
		if e = windows.GetVolumePathName(ptr, &root[0], uint32(len(root))); e != nil {
			return v, e
		}
		rel, e := filepath.Rel(windows.UTF16ToString(root), filepath.Clean(o.Source))
		if e != nil || !filepath.IsLocal(rel) {
			return v, errors.New("invalid VSS-relative path")
		}
		v.archive(ctx, filepath.Join(dev+"\\", rel), o, windowsMeta)
		return v, nil
	}
	drive, err := openPhysical(v, disk)
	if err != nil {
		return v, err
	}
	v.layout["sector_size"] = disk.SectorSize
	if o.Mode == "disk" {
		if _, err = diskLayout(drive, disk.Size, disk.SectorSize, v.layout); err != nil {
			return v, err
		}
	}
	buf, free, e := vssAlloc(imagingBlock)
	if e != nil {
		return v, e
	}
	v.onClose(func() error { free(); return nil })
	var readers []io.Reader
	pos := int64(0)
	for _, vol := range selected {
		extent := vol.Extents[0]
		if extent.Offset < pos || extent.Length <= 0 || extent.Offset > disk.Size-extent.Length {
			return v, errors.New("invalid Windows disk extent")
		}
		if o.Mode == "disk" && extent.Offset > pos {
			readers = append(readers, io.NewSectionReader(drive, pos, extent.Offset-pos))
		}
		pos = extent.Offset + extent.Length
		if o.Mode == "partition" {
			v.layout["size"] = extent.Length
		}
		device := paths[vol.ID]
		if device == "" {
			readers = append(readers, io.NewSectionReader(drive, extent.Offset, extent.Length))
			continue
		}
		d, e := vssOpenShadow(device, device, extent.Length, disk.SectorSize)
		if e != nil {
			return v, e
		}
		v.onClose(func() error { d.Close(); return nil })
		reader := &shadowReader{disk: d, buf: buf, run: r}
		if strings.EqualFold(vol.FS, "NTFS") {
			mask, _, e := vssMaskOf(d, device, o.ExcludePaging, &vssVolumeStats{}, r.logf)
			if e != nil {
				return v, e
			}
			if o.ExcludeShadow {
				if e = skipShadowStorage(device, mask); e != nil {
					return v, e
				}
			}
			reader.mask = mask
			v.metrics.Mode = "bitmap_hash"
			v.track(ctx, ntfsChanges{stateName(r.a, vol.ID), vol.ID, d, mask.cluster})
			if r.a.stageTwoAllowed() {
				if call, closeVolume, err := volumeIO(vol.ID); err == nil {
					cbt := kernelChanges{call, vol.ID, extent.Length}
					if _, _, err = cbt.query(ctx); err == nil {
						v.track(ctx, cbt)
					}
					closeVolume()
				}
			}
		} else {
			v.metrics.Reason = journalFallback(vol.FS, journalState{}, journalState{}, nil)
			if strings.EqualFold(vol.FS, "ReFS") {
				if mask, e := refsMask(d, device); e == nil {
					reader.mask = mask
					v.metrics.Mode = "bitmap_hash"
				} else {
					v.metrics.Reason += ". RAW fallback: " + e.Error()
				}
			} else {
				v.metrics.Reason += ". Unknown allocation layout, reading the complete volume."
			}
		}
		readers = append(readers, reader)
	}
	if o.Mode == "disk" && pos < disk.Size {
		readers = append(readers, io.NewSectionReader(drive, pos, disk.Size-pos))
	}
	v.Reader = io.MultiReader(readers...)
	return v, nil
}

// ReFS exposes an allocation bitmap but has no NTFS volume data. Consult
// the same shadow for both values and retain every byte on disagreement.
func refsMask(d *vssDevice, device string) (*vssMask, error) {
	ptr, err := windows.UTF16PtrFromString(strings.TrimSuffix(device, "\\") + "\\")
	if err != nil {
		return nil, err
	}
	var sectors, bytesPerSector, free, total uint32
	ok, _, e := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetDiskFreeSpaceW").Call(
		uintptr(unsafe.Pointer(ptr)), uintptr(unsafe.Pointer(&sectors)), uintptr(unsafe.Pointer(&bytesPerSector)), uintptr(unsafe.Pointer(&free)), uintptr(unsafe.Pointer(&total)))
	if ok == 0 {
		return nil, e
	}
	bits, count, err := vssBitmap(d.h)
	if err != nil {
		return nil, err
	}
	if count != int64(total) || int64(bytesPerSector) != d.sector || sectors == 0 || sectors > imagingBlock/512 {
		return nil, errors.New("ReFS allocation geometry mismatch")
	}
	return newVSSMask(bits, count, int64(sectors)*d.sector, d.length)
}
