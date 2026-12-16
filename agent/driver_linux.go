// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"bytes"
	"context"
	"crypto/x509"
	"debug/elf"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const moduleBlacklist = "/etc/modprobe.d/ulrmm-cbt-rollback.conf"
const moduleDeny = "# Managed by ULRMM\nblacklist blksnap\ninstall blksnap /bin/false\n"

func init() {
	nativeDriver = driverOS{inspect: linuxDriverState, sync: linuxTrust, prepare: checkModule,
		plan: "blacklist and unload blksnap", disable: disableModule, health: moduleHealth,
		install: func(ctx context.Context, dir string) error {
			if b, e := os.ReadFile(moduleBlacklist); e == nil && string(b) == moduleDeny {
				if e = os.Remove(moduleBlacklist); e != nil {
					return e
				}
			}
			return exec.CommandContext(ctx, "insmod", filepath.Join(dir, "package.ko")).Run()
		}}
}

func linuxBoot() string {
	value, err := os.ReadFile("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")
	if err == nil && len(value) == 5 {
		if value[4] == 1 {
			return "on"
		}
		if value[4] == 0 {
			return "off"
		}
	}
	return "unsupported"
}
func linuxCA(root string) (string, string) {
	if _, err := exec.LookPath("update-ca-certificates"); err == nil {
		return filepath.Join("/usr/local/share/ca-certificates", "ulrmm-code-"+root+".crt"), "update-ca-certificates"
	}
	return filepath.Join("/etc/pki/ca-trust/source/anchors", "ulrmm-code-"+root+".crt"), "update-ca-trust"
}
func rootPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}
func linuxTrust(ctx context.Context, dir string, t *driverTrust, add bool) error {
	chain, err := t.certificates()
	if err != nil {
		return err
	}
	path, tool := linuxCA(t.Root)
	if _, err = exec.LookPath(tool); err != nil {
		return err
	}
	mok := filepath.Join(dir, "publisher.der")
	if add {
		if err = writeFileSynced(path, rootPEM(chain[2]), 0644); err != nil {
			return err
		}
		if err = writeFileSynced(mok, chain[0].Raw, 0600); err != nil {
			return err
		}
	} else {
		for _, file := range []string{path, mok} {
			if err = os.Remove(file); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	if !add && tool == "update-ca-certificates" {
		// A normal update can leave the removed .pem symlink in the hash directory.
		return exec.CommandContext(ctx, tool, "--fresh").Run()
	}
	return exec.CommandContext(ctx, tool).Run()
}
func linuxDriverState(ctx context.Context, dir string, t *driverTrust) map[string]string {
	h := map[string]string{"sync": "unassigned", "secure_boot": linuxBoot(), "cbt": fallbackMode("linux"), "module": "absent", "mok": "not_enrolled"}
	if moduleHealth(ctx) == nil {
		h["module"] = "active"
		h["cbt"] = "stage2_kernel_cbt"
	} else if _, err := os.Stat("/sys/module/blksnap"); err == nil {
		h["module"] = "unhealthy"
	} else if _, e := captureCommand(ctx, "modinfo", "blksnap"); e == nil {
		h["module"] = "installed"
	}
	if s, e := captureCommand(ctx, "dkms", "status", "-m", "blksnap"); e == nil && s != "" {
		h["module"] += " / " + clip(s, 165)
	}
	if h["secure_boot"] == "off" {
		h["mok"] = "secure_boot_off"
	}
	if t == nil {
		return h
	}
	h["sync"] = "missing"
	chain, e := t.certificates()
	if e != nil {
		return h
	}
	path, _ := linuxCA(t.Root)
	ca, _ := os.ReadFile(path)
	if bytes.Equal(ca, rootPEM(chain[2])) && exec.CommandContext(ctx, "openssl", "verify", "-check_ss_sig", path).Run() == nil {
		h["root"] = t.Root
	}
	file := filepath.Join(dir, "publisher.der")
	leaf, _ := os.ReadFile(file)
	if bytes.Equal(leaf, chain[0].Raw) {
		h["publisher"] = certID(chain[0])
		if h["root"] == t.Root {
			h["sync"] = "ready"
		}
		if h["secure_boot"] != "off" {
			if _, err := captureCommand(ctx, "mokutil", "--test-key", file); err == nil {
				h["mok"] = "enrolled"
			} else if out, err := captureCommand(ctx, "mokutil", "--list-new"); err == nil && strings.Contains(out, chain[0].Subject.CommonName) {
				h["mok"] = "pending_reboot"
			}
		}
	}
	return h
}

func checkModule(ctx context.Context, dir, method string, leaf *x509.Certificate) error {
	file := filepath.Join(dir, "package.ko")
	if err := os.Rename(filepath.Join(dir, "package"), file); err != nil {
		return err
	}
	mod, err := elf.Open(file)
	if err != nil {
		return errors.New("invalid ELF module")
	}
	defer mod.Close()
	machines := map[string]elf.Machine{"amd64": elf.EM_X86_64, "386": elf.EM_386, "arm64": elf.EM_AARCH64, "arm": elf.EM_ARM}
	if mod.Type != elf.ET_REL || mod.Machine != machines[runtime.GOARCH] || mod.Data != elf.ELFDATA2LSB {
		return errors.New("ELF target mismatch")
	}
	name, e := captureCommand(ctx, "modinfo", "-F", "name", file)
	version, v := captureCommand(ctx, "modinfo", "-F", "vermagic", file)
	release, r := captureCommand(ctx, "uname", "-r")
	if e != nil || v != nil || r != nil || name != "blksnap" || !strings.HasPrefix(version, release+" ") {
		return errors.New("expected blksnap for the running kernel")
	}
	if _, err = os.Stat("/sys/module/blksnap"); !os.IsNotExist(err) {
		return errors.New("existing module must be serviced separately")
	}
	if b, e := os.ReadFile(moduleBlacklist); !os.IsNotExist(e) && (e != nil || string(b) != moduleDeny) {
		return errors.New("external module policy present")
	}
	return verifyModule(ctx, dir, file, leaf)
}
func verifyModule(ctx context.Context, dir, file string, leaf *x509.Certificate) error {
	const trailer = "~Module signature appended~\n"
	raw, e := os.ReadFile(file)
	end := len(raw) - len(trailer) - 12
	if e != nil || end <= 4 || !bytes.HasSuffix(raw, []byte(trailer)) || !bytes.Equal(raw[end:end+8], []byte{0, 0, 2, 0, 0, 0, 0, 0}) {
		return errors.New("unsigned module")
	}
	size := int(binary.BigEndian.Uint32(raw[end+8 : end+12]))
	if size <= 0 || size >= end {
		return errors.New("invalid PKCS#7 length")
	}
	for name, data := range map[string][]byte{"content": raw[:end-size], "signature": raw[end-size : end], "publisher": rootPEM(leaf)} {
		if e = writeFileSynced(filepath.Join(dir, name), data, 0600); e != nil {
			return fmt.Errorf("cannot stage module verification: %w", e)
		}
	}
	cmd := exec.CommandContext(ctx, "openssl", "cms", "-verify", "-binary", "-inform", "DER", "-in", "signature", "-content", "content", "-nointern", "-certfile", "publisher", "-noverify", "-out", os.DevNull)
	cmd.Dir = dir
	if cmd.Run() != nil {
		return errors.New("module signature does not match enrolled MOK publisher")
	}
	return nil
}
func moduleHealth(ctx context.Context) error {
	dev, e := os.Stat("/dev/blksnap-control")
	if e != nil || dev.Mode()&os.ModeCharDevice == 0 {
		return errors.New("missing blksnap control device")
	}
	_, e = captureCommand(ctx, "blksnap", "snapshot_collect")
	return e
}
func disableModule(ctx context.Context) error {
	err := writeFileSynced(moduleBlacklist, []byte(moduleDeny), 0644)
	if _, e := os.Stat("/sys/module/blksnap"); !os.IsNotExist(e) {
		err = errors.Join(err, exec.CommandContext(ctx, "rmmod", "blksnap").Run())
	}
	return err
}
