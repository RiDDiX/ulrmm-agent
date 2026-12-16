// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"archive/zip"
	"context"
	"crypto/x509"
	"debug/pe"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/windows"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

func init() {
	nativeDriver = driverOS{inspect: windowsDriverState, sync: windowsTrust, prepare: windowsPackage,
		install: func(ctx context.Context, dir string) error {
			return exec.CommandContext(ctx, driverSystem("pnputil.exe"), "/add-driver", filepath.Join(dir, "ulrmmcbt.inf"), "/install").Run()
		}, health: windowsDriverHealth, disable: disableCBT, plan: "disable ULRMMCBT (Start=4) and stop"}
}
func driverOwnerOK(dir string, fi os.FileInfo) bool {
	return RestrictToAdmins(dir) == nil
}
func driverSystem(name string) string {
	return filepath.Join(os.Getenv("SystemRoot"), "System32", name)
}
func driverPS(ctx context.Context, code string, env ...string) (string, error) {
	exe := driverSystem("WindowsPowerShell\\v1.0\\powershell.exe")
	cmd := exec.CommandContext(ctx, exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; "+code)
	cmd.Env = append(os.Environ(), env...)
	b, e := boundedOutput(cmd, 16384)
	return strings.TrimSpace(string(b)), e
}

const storeOps = `
function CertID($c) { return [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($c.RawData)).Replace('-','').ToLowerInvariant() }
function Sync-Cert($store,$raw) {
 $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($raw))
 $path = "Cert:\LocalMachine\$store\" + $cert.Thumbprint
 $found = Test-Path -LiteralPath $path
 if ($found -and (CertID (Get-Item -LiteralPath $path)) -ne (CertID $cert)) { throw 'thumbprint conflict' }
 if ($env:UL_MODE -eq 'add' -and !$found) {
  $s = [Security.Cryptography.X509Certificates.X509Store]::new($store,'LocalMachine')
  $s.Open('ReadWrite')
  try { $s.Add($cert) } finally { $s.Close() }
 }
 if ($env:UL_MODE -eq 'remove' -and $found) { Remove-Item -LiteralPath $path }
 if (Test-Path -LiteralPath $path) { return (CertID (Get-Item -LiteralPath $path)) }
 return ''
}
`

func windowsTrustEnv(t *driverTrust, mode string) ([]string, error) {
	chain, e := t.certificates()
	if e != nil {
		return nil, e
	}
	return []string{"UL_MODE=" + mode, "UL_ROOT=" + base64.StdEncoding.EncodeToString(chain[2].Raw), "UL_LEAF=" + base64.StdEncoding.EncodeToString(chain[0].Raw)}, nil
}
func windowsTrust(ctx context.Context, dir string, t *driverTrust, add bool) error {
	mode := "remove"
	if add {
		mode = "add"
	}
	env, e := windowsTrustEnv(t, mode)
	if e != nil {
		return e
	}
	_, e = driverPS(ctx, storeOps+"Sync-Cert Root $env:UL_ROOT; Sync-Cert TrustedPublisher $env:UL_LEAF", env...)
	return e
}
func windowsDriverState(ctx context.Context, dir string, t *driverTrust) map[string]string {
	h := map[string]string{"sync": "unassigned", "secure_boot": "unsupported", "testsigning": "unknown", "cbt": fallbackMode("windows")}
	env := []string{"UL_MODE=none"}
	if t != nil {
		h["sync"] = "missing"
		var e error
		env, e = windowsTrustEnv(t, "inspect")
		if e != nil {
			return h
		}
	}
	result, e := driverPS(ctx, storeOps+`
 $out=@{secure_boot='unsupported'; testsigning='unknown'}
 try { if (Confirm-SecureBootUEFI) { $out.secure_boot='on' } else { $out.secure_boot='off' } } catch {}
 $boot = & "$env:SystemRoot\System32\bcdedit.exe" /enum '{current}'
 if ($LASTEXITCODE -eq 0) {
  $out.testsigning='off'
  if ($boot -match '^\s*testsigning\s+(Yes|Ja|On|1)\s*$') { $out.testsigning='on' }
 }
 if ($env:UL_MODE -eq 'inspect') {
  $out.root=Sync-Cert Root $env:UL_ROOT
  $out.publisher=Sync-Cert TrustedPublisher $env:UL_LEAF
 }
 $out | ConvertTo-Json -Compress
`, env...)
	if e != nil || json.Unmarshal([]byte(result), &h) != nil {
		h["diagnostic"] = "Windows trust inspection failed"
		return h
	}
	if t != nil && h["root"] == t.Root && h["publisher"] != "" {
		h["sync"] = "ready"
	}
	if windowsDriverHealth(ctx) == nil {
		h["cbt"] = "stage2_kernel_cbt"
		h["module"] = "ULRMMCBT active"
	}
	return h
}

func extractCBT(dir string) error {
	z, e := zip.OpenReader(filepath.Join(dir, "package"))
	if e != nil {
		return e
	}
	defer z.Close()
	if len(z.File) > 128 {
		return errors.New("oversized package")
	}
	found := 0
	for _, f := range z.File {
		name := strings.ToLower(filepath.Base(f.Name))
		if name != "ulrmmcbt.sys" && name != "ulrmmcbt.inf" && name != "ulrmmcbt.cat" {
			continue
		}
		if !filepath.IsLocal(f.Name) || !f.Mode().IsRegular() || f.UncompressedSize64 > 64<<20 {
			return errors.New("unsafe driver entry")
		}
		r, e := f.Open()
		if e != nil {
			return e
		}
		out, e := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			r.Close()
			return e
		}
		n, e := io.Copy(out, io.LimitReader(r, 64<<20+1))
		if errors.Join(e, out.Sync(), out.Close(), r.Close()) != nil || n == 0 || uint64(n) != f.UncompressedSize64 {
			return errors.New("incomplete driver entry")
		}
		found++
	}
	if found != 3 {
		return errors.New("incomplete package")
	}
	return nil
}
func windowsPackage(ctx context.Context, dir, method string, leaf *x509.Certificate) error {
	if extractCBT(dir) != nil {
		return errors.New("expected unique ULRMMCBT SYS, CAT and INF files")
	}
	path := func(ext string) string { return filepath.Join(dir, "ulrmmcbt."+ext) }
	sys, e := pe.Open(path("sys"))
	if e != nil {
		return errors.New("invalid driver PE")
	}
	defer sys.Close()
	expected := map[string]uint16{"amd64": pe.IMAGE_FILE_MACHINE_AMD64, "386": pe.IMAGE_FILE_MACHINE_I386, "arm64": pe.IMAGE_FILE_MACHINE_ARM64}
	if expected[runtime.GOARCH] != sys.Machine {
		return errors.New("driver PE architecture mismatch")
	}
	policy := "/pa"
	if method == "microsoft" {
		policy = "/kp"
	}
	for _, ext := range []string{"sys", "inf"} {
		if exec.CommandContext(ctx, "signtool.exe", "verify", policy, "/c", path("cat"), path(ext)).Run() != nil {
			return errors.New("kernel policy or catalog member verification failed. Check SignTool and driver approval")
		}
	}
	_, e = driverPS(ctx, storeOps+`
 if (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\ULRMMCBT') { throw 'service already installed' }
 $a=Get-AuthenticodeSignature -LiteralPath $env:UL_CATALOG
 if ($a.Status -ne 'Valid') { throw 'catalog not trusted' }
 if ($env:UL_METHOD -eq 'microsoft') {
  if ($a.SignerCertificate.Subject -notmatch '(^|, )CN=Microsoft Windows Hardware Compatibility Publisher(,|$)') { throw 'not Microsoft hardware approved' }
 } elseif ((CertID $a.SignerCertificate) -ne $env:UL_EXPECTED) { throw 'unexpected publisher' }
`, "UL_CATALOG="+path("cat"), "UL_METHOD="+method, "UL_EXPECTED="+certID(leaf))
	if e != nil {
		return errors.New("catalog publisher refused or service already installed")
	}
	return nil
}
func disableCBT(ctx context.Context) error {
	_, e := driverPS(ctx, `
 if (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\ULRMMCBT') {
  & "$env:SystemRoot\System32\sc.exe" config ULRMMCBT start= disabled
  if ($LASTEXITCODE -ne 0) { throw 'disable failed' }
  & "$env:SystemRoot\System32\sc.exe" stop ULRMMCBT | Out-Null
 }
`)
	return e
}
func volumeIO(volume string) (cbtIO, func(), error) {
	name, e := windows.UTF16PtrFromString(strings.TrimSuffix(volume, "\\"))
	if e != nil {
		return nil, nil, e
	}
	h, e := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if e != nil {
		return nil, nil, e
	}
	return func(ctx context.Context, op uint32, in, out []byte) (int, error) {
		if e := ctx.Err(); e != nil {
			return 0, e
		}
		var src *byte
		if len(in) > 0 {
			src = &in[0]
		}
		var n uint32
		err := windows.DeviceIoControl(h, op, src, uint32(len(in)), &out[0], uint32(len(out)), &n, nil)
		return int(n), err
	}, func() { windows.CloseHandle(h) }, nil
}
func windowsDriverHealth(ctx context.Context) error {
	mask, e := windows.GetLogicalDrives()
	if e != nil {
		return e
	}
	for i := 0; i < 26; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		root := fmt.Sprintf("%c:\\", 'A'+i)
		ptr, _ := windows.UTF16PtrFromString(root)
		if windows.GetDriveType(ptr) != windows.DRIVE_FIXED {
			continue
		}
		call, closeVolume, err := volumeIO("\\\\.\\" + root)
		if err != nil {
			continue
		}
		_, _, err = (kernelChanges{call: call}).query(ctx)
		closeVolume()
		if err == nil {
			return nil
		}
	}
	return errors.New("ULRMMCBT not responding on a fixed volume")
}
