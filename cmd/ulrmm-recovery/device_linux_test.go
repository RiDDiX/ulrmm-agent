// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOfflineMap(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if e := os.Mkdir(filepath.Join(root, "etc"), 0755); e != nil {
		t.Fatal(e)
	}
	for path, text := range map[string]string{"fstab": "UUID=old / ext4 defaults 0 1 # UUID=old\n", "crypttab": "system PARTUUID=old none luks\n"} {
		if e := os.WriteFile(filepath.Join(root, "etc", path), []byte(text), 0600); e != nil {
			t.Fatal(e)
		}
	}
	for i := 0; i < 2; i++ {
		if e := fixLinux(root, map[string]string{"old": "new"}); e != nil {
			t.Fatal(e)
		}
	}
	for path, match := range map[string]string{"fstab": "UUID=new / ext4 defaults 0 1 # UUID=old", "crypttab": "PARTUUID=new", "initramfs-tools/modules": "virtio_blk"} {
		raw, e := os.ReadFile(filepath.Join(root, "etc", path))
		if e != nil || strings.Count(string(raw), match) != 1 {
			t.Fatal(path, e, string(raw))
		}
	}
	if part("/dev/nvme0n1", 3) != "/dev/nvme0n1p3" || part("/dev/vda", 2) != "/dev/vda2" {
		t.Fatal("wrong target")
	}
}
