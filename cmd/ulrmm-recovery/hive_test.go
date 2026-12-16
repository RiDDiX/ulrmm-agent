// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// Single hbin, compressed nk names and inline REG_DWORD values.
func systemFixture() []byte {
	data := make([]byte, 8192)
	copy(data, "regf")
	le.PutUint32(data[40:], 4096)
	b := data[4096:]
	copy(b, "hbin")
	le.PutUint32(b[8:], 4096)
	next := 32
	alloc := func(n int) (uint32, []byte) {
		pos := next
		size := (n + 11) &^ 7
		next += size
		le.PutUint32(b[pos:], uint32(-size))
		return uint32(pos), b[pos+4 : pos+4+n]
	}
	key := func(name string, children ...uint32) (uint32, []byte) {
		pos, n := alloc(76 + len(name))
		copy(n, "nk")
		n[2] = 0x20
		le.PutUint16(n[72:], uint16(len(name)))
		copy(n[76:], name)
		if len(children) > 0 {
			index, list := alloc(4 + len(children)*8)
			copy(list, "lh")
			le.PutUint16(list[2:], uint16(len(children)))
			for i, c := range children {
				le.PutUint32(list[4+i*8:], c)
			}
			le.PutUint32(n[20:], uint32(len(children)))
			le.PutUint32(n[28:], index)
		}
		return pos, n
	}
	value := func(name, label string, dword uint32) uint32 {
		pos, n := key(name)
		index, list := alloc(4)
		vk, v := alloc(20 + len(label))
		copy(v, "vk")
		le.PutUint16(v[2:], uint16(len(label)))
		le.PutUint32(v[4:], 0x80000004)
		le.PutUint32(v[8:], dword)
		le.PutUint32(v[12:], 4)
		v[16] = 1
		copy(v[20:], label)
		le.PutUint32(list, vk)
		le.PutUint32(n[36:], 1)
		le.PutUint32(n[40:], index)
		return pos
	}
	sel := value("Select", "Current", 2)
	control := func(name string) uint32 {
		services, _ := key("Services", value("viostor", "Start", 3))
		index, _ := key(name, services)
		return index
	}
	root, _ := key("ROOT", sel, control("ControlSet001"), control("ControlSet002"))
	le.PutUint32(b[next:], uint32(len(b)-next))
	le.PutUint32(data[36:], root)
	var sum uint32
	for i := 0; i < 508; i += 4 {
		sum ^= le.Uint32(data[i:])
	}
	le.PutUint32(data[508:], sum)
	return data
}

func TestOfflineHive(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "SYSTEM")
	original := systemFixture()
	if e := os.WriteFile(path, original, 0600); e != nil {
		t.Fatal(e)
	}
	names := []string{"viostor"}
	backup := path + ".ulrmm.bak"
	e := serviceHive(path, names, func() error {
		b, e := os.ReadFile(backup)
		if e != nil || !bytes.Equal(b, original) {
			t.Fatal("missing pre-DISM backup")
		}
		return nil
	})
	if e != nil {
		t.Fatal(e)
	}
	actual, e := readHive(path)
	if e != nil {
		t.Fatal(e)
	}
	earlier, e := actual.dword([]string{"ControlSet001", "Services", "viostor"}, "Start")
	if e != nil || le.Uint32(earlier) != 3 {
		t.Fatal("wrong control set")
	}
	fields, e := actual.starts(names)
	if e != nil || le.Uint32(fields[0]) != 0 {
		t.Fatal("boot service not enabled")
	}
	if serviceHive(path, names, nil) == nil {
		t.Fatal("backup reused")
	}
	saved, e := os.Stat(backup)
	if e != nil || saved.Mode().Perm()&0222 != 0 {
		t.Fatal("writable backup")
	}
	for _, bad := range []int{0, 4, 36, 508, 4096, 4104, 4128} {
		b := bytes.Clone(original)
		b[bad] ^= 1
		if _, e = parseHive(b); e == nil {
			t.Fatalf("invalid hive accepted at %d", bad)
		}
	}
}
