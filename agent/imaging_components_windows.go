// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"errors"
	"fmt"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Layout of VSS_COMPONENTINFO through cDependencies (vsbackup.h).
type componentInfo struct {
	typ                                        uint32
	logical, name, caption                     *uint16
	icon                                       *byte
	iconSize                                   uint32
	restore, notify, selectable, selectRestore byte
	flags                                      uint32
	counts                                     [3]uint32
	dependencies                               uint32
}
type writerComponent struct {
	instance, writer windows.GUID
	typ              uint32
	logical, name    string
	selectable       bool
}

func (c *writerComponent) call(r *vssRequester, success bool) error {
	args := append(vssGUIDArgs(&c.instance), vssGUIDArgs(&c.writer)...)
	name, e := windows.UTF16PtrFromString(c.name)
	if e != nil {
		return e
	}
	var logical *uint16
	if c.logical != "" {
		logical, e = windows.UTF16PtrFromString(c.logical)
		if e != nil {
			return e
		}
	}
	args = append(args, uintptr(c.typ), uintptr(unsafe.Pointer(logical)), uintptr(unsafe.Pointer(name)))
	step, slot := "AddComponent", 13
	if success {
		step, slot = "SetBackupSucceeded", 20
		args = append(args, 1)
	}
	result := r.bc.call(slot, args...)
	runtime.KeepAlive(c)
	runtime.KeepAlive(name)
	runtime.KeepAlive(logical)
	return vssFailed(step, result)
}

type nativeVSS struct {
	r          *vssRequester
	flow       *writerFlow
	volumes    []vssVolume
	ids        map[string]windows.GUID
	components []writerComponent
	full, done bool
}

func (op *nativeVSS) metadata() error {
	r := op.r
	if e := r.async(vGatherWriterMetadata, "GatherWriterMetadata"); e != nil {
		return e
	}
	if !op.full {
		return nil
	}
	defer r.bc.call(12)
	if e := vssFailed("GetWriterMetadataCount", r.bc.call(10, uintptr(unsafe.Pointer(&r.out.count)))); e != nil {
		return e
	}
	for i := uint32(0); i < r.out.count; i++ {
		if e := op.selectWriter(i); e != nil {
			return e
		}
	}
	return nil
}

// Keep COM out-parameters at stable addresses, including on 32-bit Windows.
type writerOutput struct {
	instance, writer                       windows.GUID
	meta, component, desc                  vssCOM
	info                                   *componentInfo
	name, path                             *uint16
	usage, source, include, exclude, count uint32
}

func (op *nativeVSS) selectWriter(index uint32) error {
	out := new(writerOutput)
	var pin runtime.Pinner
	pin.Pin(out)
	defer pin.Unpin()
	if e := vssFailed("GetWriterMetadata", op.r.bc.call(11, uintptr(index), uintptr(unsafe.Pointer(&out.instance)), uintptr(unsafe.Pointer(&out.meta.p)))); e != nil {
		return e
	}
	defer out.meta.call(vRelease)
	if e := vssFailed("GetIdentity", out.meta.call(3, uintptr(unsafe.Pointer(&out.instance)), uintptr(unsafe.Pointer(&out.writer)), uintptr(unsafe.Pointer(&out.name)), uintptr(unsafe.Pointer(&out.usage)), uintptr(unsafe.Pointer(&out.source)))); e != nil {
		return e
	}
	name := windows.UTF16PtrToString(out.name)
	procSysFreeString.Call(uintptr(unsafe.Pointer(out.name)))
	if e := vssFailed("GetFileCounts", out.meta.call(4, uintptr(unsafe.Pointer(&out.include)), uintptr(unsafe.Pointer(&out.exclude)), uintptr(unsafe.Pointer(&out.count)))); e != nil {
		return e
	}
	// Never report a partial database or dependent component as a full backup.
	// Files outside the snapshot set, unresolved paths and dependencies keep
	// the writer in copy scope. File policies never request log truncation.
	var components []writerComponent
	if out.include != 0 {
		return nil
	}
	for i := uint32(0); i < out.count; i++ {
		c, ok, e := op.component(out, i)
		if e != nil {
			return e
		}
		if !ok {
			return nil
		}
		components = append(components, c)
	}
	for i := range components {
		c := &components[i]
		child := false
		for _, p := range components {
			if !p.selectable {
				continue
			}
			ancestor := strings.ToLower(strings.TrimPrefix(p.logical+"\\"+p.name, "\\"))
			if strings.HasPrefix(strings.ToLower(c.logical)+"\\", ancestor+"\\") {
				child = true
				break
			}
		}
		if child {
			continue
		}
		if err := c.call(op.r, false); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		op.components = append(op.components, *c)
		op.flow.included[name] = true
	}
	return nil
}
func (op *nativeVSS) component(out *writerOutput, i uint32) (writerComponent, bool, error) {
	var c writerComponent
	if e := vssFailed("GetComponent", out.meta.call(7, uintptr(i), uintptr(unsafe.Pointer(&out.component.p)))); e != nil {
		return c, false, e
	}
	defer out.component.call(vRelease)
	if e := vssFailed("GetComponentInfo", out.component.call(3, uintptr(unsafe.Pointer(&out.info)))); e != nil {
		return c, false, e
	}
	info := out.info
	if info == nil {
		return c, false, errors.New("missing VSS component metadata")
	}
	defer out.component.call(4, uintptr(unsafe.Pointer(info)))
	c = writerComponent{out.instance, out.writer, info.typ, windows.UTF16PtrToString(info.logical), windows.UTF16PtrToString(info.name), info.selectable != 0}
	if info.dependencies != 0 {
		return c, false, nil
	}
	covered := false
	for k, n := range info.counts {
		for j := uint32(0); j < n; j++ {
			if e := vssFailed("Get writer file", out.component.call(5+k, uintptr(j), uintptr(unsafe.Pointer(&out.desc.p)))); e != nil {
				return c, false, e
			}
			hr := out.desc.call(3, uintptr(unsafe.Pointer(&out.path)))
			out.desc.call(vRelease)
			if e := vssFailed("GetPath", hr); e != nil {
				return c, false, e
			}
			file := windows.UTF16PtrToString(out.path)
			procSysFreeString.Call(uintptr(unsafe.Pointer(out.path)))
			ptr, e := windows.UTF16PtrFromString(file)
			if e != nil {
				return c, false, e
			}
			expanded := make([]uint16, 32768)
			size, e := windows.ExpandEnvironmentStrings(ptr, &expanded[0], uint32(len(expanded)))
			if e != nil {
				return c, false, e
			}
			if size == 0 || size > uint32(len(expanded)) {
				return c, false, nil
			}
			volume := vssVolumeOf(windows.UTF16ToString(expanded))
			if _, known := op.ids[volume]; !known {
				return c, false, nil
			}
			covered = true
		}
	}
	return c, covered, nil
}
func (op *nativeVSS) health() ([]vssWriter, error) { return op.r.writers() }
func (op *nativeVSS) prepare() error {
	if e := op.r.start(); e != nil {
		return e
	}
	for _, volume := range op.volumes {
		id, ok, hr := op.r.add(volume.ID)
		if !ok || hr != 0 {
			return fmt.Errorf("VSS cannot include %s: %s", volume.ID, vssHR(hr))
		}
		op.ids[volume.ID] = id
	}
	return op.r.async(vPrepareForBackup, "PrepareForBackup")
}
func (op *nativeVSS) snapshot() error { return op.r.async(vDoSnapshotSet, "DoSnapshotSet") }
func (op *nativeVSS) succeeded() error {
	for i := range op.components {
		if e := op.components[i].call(op.r, true); e != nil {
			return e
		}
	}
	return nil
}
func (op *nativeVSS) complete() error {
	if e := op.r.async(vBackupComplete, "BackupComplete"); e != nil {
		return e
	}
	op.done = true
	return nil
}
func (op *nativeVSS) close() error {
	if !op.done && op.r.started {
		op.r.bc.call(vAbortBackup)
	}
	op.r.release()
	return nil
}
