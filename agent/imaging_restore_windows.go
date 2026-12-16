// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"archive/tar"
	"encoding/base64"
	"errors"
	"os"
	"strconv"
	"unsafe"

	"golang.org/x/sys/windows"
)

func platformMetadata(f *os.File, h *tar.Header) error {
	records := h.PAXRecords
	if records["ULRMM.security"] == "" {
		return nil
	}
	b, e := base64.StdEncoding.DecodeString(records["ULRMM.security"])
	if e != nil || len(b) < 20 || len(b) > 65536 {
		return errors.New("invalid security descriptor")
	}
	flags := windows.OWNER_SECURITY_INFORMATION | windows.GROUP_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION
	valid, _, _ := windows.NewLazySystemDLL("ntdll.dll").NewProc("RtlValidRelativeSecurityDescriptor").Call(uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), uintptr(flags))
	if valid&255 == 0 {
		return errors.New("invalid relative security descriptor")
	}
	sd := (*windows.SECURITY_DESCRIPTOR)(unsafe.Pointer(&b[0]))
	owner, _, e := sd.Owner()
	if e != nil {
		return e
	}
	group, _, e := sd.Group()
	if e != nil {
		return e
	}
	acl, _, e := sd.DACL()
	if e != nil {
		return e
	}
	raw, _, err := windows.NewLazySystemDLL("kernel32.dll").NewProc("ReOpenFile").Call(f.Fd(), windows.WRITE_DAC|windows.WRITE_OWNER|windows.FILE_WRITE_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT)
	handle := windows.Handle(raw)
	if handle == windows.InvalidHandle {
		return err
	}
	defer windows.CloseHandle(handle)
	created, e := strconv.ParseInt(records["ULRMM.creation"], 10, 64)
	if e != nil {
		return e
	}
	attr, e := strconv.ParseUint(records["ULRMM.attributes"], 10, 32)
	if e != nil {
		return e
	}
	info := struct {
		Creation, Access, Write, Change int64
		Attributes                      uint32
		Padding                         uint32
	}{Creation: created/100 + 116444736000000000, Attributes: uint32(attr) & (windows.FILE_ATTRIBUTE_READONLY | windows.FILE_ATTRIBUTE_HIDDEN | windows.FILE_ATTRIBUTE_SYSTEM | windows.FILE_ATTRIBUTE_ARCHIVE | windows.FILE_ATTRIBUTE_NOT_CONTENT_INDEXED)}
	if e = windows.SetFileInformationByHandle(handle, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); e != nil {
		return e
	}
	return windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.SECURITY_INFORMATION(flags), owner, group, acl, nil)
}
