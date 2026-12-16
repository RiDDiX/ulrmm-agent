// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode/utf16"
)

// Offline, fixed-size DWORD edits only. DISM owns INF service registration,
// hardware IDs and allocation of new registry cells.
var badHive = errors.New("invalid, dirty or unsupported SYSTEM hive")

type hive struct {
	data  []byte
	cells map[uint32][]byte
	root  []byte
}

func parseHive(data []byte) (*hive, error) {
	if len(data) < 8192 || string(data[:4]) != "regf" || le.Uint32(data[4:]) != le.Uint32(data[8:]) {
		return nil, badHive
	}
	var sum uint32
	for i := 0; i < 508; i += 4 {
		sum ^= le.Uint32(data[i:])
	}
	if sum == 0 {
		sum = 1
	} else if sum == 0xffffffff {
		sum--
	}
	if le.Uint32(data[508:]) != sum {
		return nil, badHive
	}
	length := int(le.Uint32(data[40:]))
	if length < 4096 || length > len(data)-4096 || length%4096 != 0 {
		return nil, badHive
	}
	h := &hive{data: data, cells: make(map[uint32][]byte)}
	bins := data[4096 : 4096+length]
	for i := 0; i < length; {
		b := bins[i:]
		if len(b) < 32 || string(b[:4]) != "hbin" || int(le.Uint32(b[4:])) != i {
			return nil, badHive
		}
		n := int(le.Uint32(b[8:]))
		if n < 4096 || n > len(b) || n%4096 != 0 {
			return nil, badHive
		}
		for j := 32; j < n; {
			sz := int64(int32(le.Uint32(b[j:])))
			allocated := sz < 0
			if allocated {
				sz = -sz
			}
			if sz < 8 || sz%8 != 0 || sz > int64(n-j) {
				return nil, badHive
			}
			if allocated {
				h.cells[uint32(i+j)] = b[j+4 : j+int(sz)]
			}
			j += int(sz)
		}
		i += n
	}
	h.root = h.cells[le.Uint32(data[36:])]
	if !node(h.root) {
		return nil, badHive
	}
	return h, nil
}
func node(n []byte) bool { return len(n) >= 76 && string(n[:2]) == "nk" }
func hiveName(b []byte, length uint16, compressed bool) string {
	if int(length) > len(b) {
		return ""
	}
	b = b[:length]
	if compressed {
		return string(b)
	}
	if len(b)%2 != 0 {
		return ""
	}
	raw := make([]uint16, len(b)/2)
	for i := range raw {
		raw[i] = le.Uint16(b[2*i:])
	}
	return string(utf16.Decode(raw))
}
func (h *hive) find(list []byte, key string, depth int) []byte {
	if len(list) < 4 || depth > 5 {
		return nil
	}
	typ := string(list[:2])
	stride := 4
	switch typ {
	case "ri", "li":
	case "lf", "lh":
		stride = 8
	default:
		return nil
	}
	count := int(le.Uint16(list[2:]))
	if count > (len(list)-4)/stride {
		return nil
	}
	for i := 0; i < count; i++ {
		child := h.cells[le.Uint32(list[4+i*stride:])]
		if typ == "ri" {
			if result := h.find(child, key, depth+1); result != nil {
				return result
			}
		} else if node(child) && strings.EqualFold(hiveName(child[76:], le.Uint16(child[72:]), child[2]&0x20 != 0), key) {
			return child
		}
	}
	return nil
}
func (h *hive) dword(path []string, key string) ([]byte, error) {
	current := h.root
	for _, name := range path {
		if !node(current) || le.Uint32(current[20:]) == 0 {
			return nil, badHive
		}
		current = h.find(h.cells[le.Uint32(current[28:])], name, 0)
	}
	if !node(current) {
		return nil, badHive
	}
	count := int(le.Uint32(current[36:]))
	list := h.cells[le.Uint32(current[40:])]
	if count < 1 || count > len(list)/4 {
		return nil, badHive
	}
	for i := 0; i < count; i++ {
		vk := h.cells[le.Uint32(list[i*4:])]
		if len(vk) < 20 || string(vk[:2]) != "vk" {
			return nil, badHive
		}
		if !strings.EqualFold(hiveName(vk[20:], le.Uint16(vk[2:]), vk[16]&1 != 0), key) {
			continue
		}
		if le.Uint32(vk[12:]) != 4 {
			return nil, badHive
		}
		switch le.Uint32(vk[4:]) {
		case 0x80000004:
			return vk[8:12], nil
		case 4:
			value := h.cells[le.Uint32(vk[8:])]
			if len(value) == 4 {
				return value, nil
			}
		}
	}
	return nil, badHive
}

func (h *hive) starts(services []string) ([][]byte, error) {
	selected, e := h.dword([]string{"Select"}, "Current")
	if e != nil {
		return nil, e
	}
	number := le.Uint32(selected)
	if number < 1 || number > 999 {
		return nil, badHive
	}
	var fields [][]byte
	for _, name := range services {
		if name == "" {
			return nil, badHive
		}
		value, e := h.dword([]string{fmt.Sprintf("ControlSet%03d", number), "Services", name}, "Start")
		if e != nil {
			return nil, fmt.Errorf("service %s: %w", name, e)
		}
		fields = append(fields, value)
	}
	return fields, nil
}

func readHive(path string) (*hive, error) {
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() || info.Size() > 512<<20 {
		return nil, badHive
	}
	data, e := os.ReadFile(path)
	if e != nil {
		return nil, e
	}
	return parseHive(data)
}
func writeNew(path string, b []byte, mode os.FileMode) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if e != nil {
		return e
	}
	_, e = f.Write(b)
	return errors.Join(e, f.Sync(), f.Close())
}
func serviceHive(path string, services []string, install func() error) error {
	original, e := readHive(path)
	if e != nil {
		return e
	}
	backup := path + ".ulrmm.bak"
	if e = writeNew(backup, original.data, 0400); e != nil {
		return e
	}
	if e = os.Chmod(backup, 0400); e != nil {
		return e
	}
	guard, e := protectBackup(backup)
	if e != nil {
		return e
	}
	defer guard.Close()
	saved, e := readHive(backup)
	if e != nil || !bytes.Equal(saved.data, original.data) {
		return badHive
	}
	if install != nil {
		if e = install(); e != nil {
			return e
		}
	}
	saved, e = readHive(backup)
	if e != nil || !bytes.Equal(saved.data, original.data) {
		return badHive
	}
	updated, e := readHive(path)
	if e != nil {
		return e
	}
	fields, e := updated.starts(services)
	if e != nil {
		return e
	}
	for _, v := range fields {
		clear(v)
	}
	if len(fields) != 0 {
		tmp := path + ".ulrmm-new"
		if e = writeNew(tmp, updated.data, 0600); e != nil {
			return e
		}
		defer os.Remove(tmp)
		check, e := readHive(tmp)
		if e != nil || !bytes.Equal(check.data, updated.data) {
			return badHive
		}
		if e = os.Rename(tmp, path); e != nil {
			return e
		}
	}
	actual, e := readHive(path)
	if e != nil || !bytes.Equal(actual.data, updated.data) {
		return badHive
	}
	fields, e = actual.starts(services)
	if e != nil {
		return e
	}
	for _, v := range fields {
		if le.Uint32(v) != 0 {
			return badHive
		}
	}
	return nil
}
