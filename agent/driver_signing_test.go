// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func driverFixture(t *testing.T) (activation, *driverTrust, map[string]string) {
	root := newTestCA(t, "test root")
	issuer := newTestCA(t, "test issuer")
	issuer.cert, _ = x509.ParseCertificate(root.sign(t, issuer.cert, &issuer.key.PublicKey))
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	leaf, _ := x509.ParseCertificate(issuer.sign(t, &x509.Certificate{NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}, &key.PublicKey))
	trust := &driverTrust{Root: certID(root.cert)}
	for _, c := range []*x509.Certificate{leaf, issuer.cert, root.cert} {
		trust.Chain += string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	h := map[string]string{"root": trust.Root, "publisher": certID(leaf), "sync": "ready", "secure_boot": "on", "testsigning": "off"}
	raw, _ := json.Marshal(signedDriver{3, fmt.Sprintf("%x", sha256.Sum256([]byte("abc"))), "manifest", "cbt.zip"})
	digest := sha256.Sum256(raw)
	sig, e := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if e != nil {
		t.Fatal(e)
	}
	return activation{ID: fmt.Sprintf("%x", make([]byte, 18)), Watchdog: 90, Platform: "windows", Arch: "amd64", Manifest: string(raw), Signature: base64.StdEncoding.EncodeToString(sig), AllowTest: true}, trust, h
}
func TestDriverGuardrail(t *testing.T) {
	t.Parallel()
	cmd, ca, h := driverFixture(t)
	for _, opt := range []bool{false, true} {
		cmd.AllowTest = opt
		_, _, err := cmd.verify(ca, "windows", "amd64", h)
		if err == nil || h["testsigning"] != "off" || h["secure_boot"] != "on" || !strings.Contains(err.Error(), "Microsoft") {
			t.Fatal(err)
		}
		t.Log(err, fallbackMode("windows"))
	}
	h["testsigning"] = "on"
	if _, _, e := cmd.verify(ca, "windows", "amd64", h); e == nil {
		t.Fatal("Secure Boot bypass")
	}
	h["secure_boot"] = "off"
	if e := driverPolicy("windows", "manifest", h, false); e == nil {
		t.Fatal("missing opt-in")
	}
	doc, _, e := cmd.verify(ca, "windows", "amd64", h)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e = cmd.verify(ca, "windows", "386", h); e == nil {
		t.Fatal("architecture mismatch")
	}
	if driverPolicy("linux", "pkcs7", map[string]string{"secure_boot": "on", "mok": "pending_reboot"}, false) == nil {
		t.Fatal("pending MOK accepted")
	}
	bad := *ca
	bad.Root = strings.Repeat("0", 64)
	if _, _, e = cmd.verify(&bad, "windows", "amd64", h); e == nil {
		t.Fatal("changed pin")
	}
	cmd.Manifest += " "
	if _, _, e = cmd.verify(ca, "windows", "amd64", h); e == nil {
		t.Fatal("changed manifest")
	}
	dir := t.TempDir()
	for _, value := range []string{"abd", "ab", "abcd"} {
		if stageDriver(dir, doc, strings.NewReader(value)) == nil {
			t.Fatal("tampered package")
		}
		if items, _ := os.ReadDir(dir); len(items) > 0 {
			t.Fatal("package published before verification")
		}
	}
	if e = stageDriver(dir, doc, strings.NewReader("abc")); e != nil {
		t.Fatal(e)
	}
}
func TestDriverWatchdog(t *testing.T) {
	t.Parallel()
	for _, failure := range []string{"load", "probe", "restart", "timeout", "heartbeat", "success"} {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()
			a := Agent{ProgramDir: t.TempDir()}
			dir := a.driverDir()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			count := 0
			fail := errors.New("controlled failure")
			ops := driverOS{plan: "disable", disable: func(context.Context) error { count++; return nil }, install: func(_ context.Context, _ string) error {
				if a.stageTwoAllowed() {
					t.Fatal("installation before marker")
				}
				if failure == "load" {
					return fail
				}
				if failure == "timeout" {
					cancel()
				}
				return nil
			}, health: func(c context.Context) error {
				if failure == "probe" {
					return fail
				}
				return c.Err()
			}}
			ack := func(_ context.Context, r activationReport) error {
				if r.Status != "healthy" || r.ID != "pilot" {
					t.Fatal(r)
				}
				if failure == "heartbeat" {
					return fail
				}
				return nil
			}
			if failure == "restart" {
				if e := persistDriver(dir, pendingDriver, rollbackPlan{"pilot", "disable"}); e != nil {
					t.Fatal(e)
				}
			} else if e := ops.activate(ctx, dir, "", "pilot", ack); e != nil {
				t.Fatal(e)
			}
			for range 2 {
				if e := ops.rollback(dir, "restart"); e != nil {
					t.Fatal(e)
				}
			}
			if _, e := os.Stat(filepath.Join(dir, pendingDriver)); !os.IsNotExist(e) {
				t.Fatal(e)
			}
			if failure == "success" {
				if count != 0 || !a.stageTwoAllowed() {
					t.Fatal("healthy driver disabled")
				}
				return
			}
			var result activationReport
			if count != 1 || a.stageTwoAllowed() || driverRead(dir, driverOutbox, &result) != nil || result.ID != "pilot" || result.Status != "rollback" {
				t.Fatal(count, result)
			}
		})
	}
}
func TestDriverCBTContract(t *testing.T) {
	t.Parallel()
	for _, fault := range []string{"", "version", "epoch", "length", "overflow"} {
		u := binary.LittleEndian
		queries := 0
		call := func(ctx context.Context, op uint32, in, out []byte) (int, error) {
			switch op {
			case cbtQuery:
				queries++
				if len(in) != 0 || len(out) != 24 {
					t.Fatal("ABI")
				}
				u.PutUint32(out, 1)
				u.PutUint32(out[4:], 20)
				u.PutUint64(out[8:], 47)
				u.PutUint32(out[16:], 65536)
				if fault == "version" {
					out[0] = 0
				}
				if fault == "epoch" && queries > 1 {
					out[8] = 48
				}
				if fault == "overflow" {
					out[20] = 1
				}
			case cbtRead:
				if len(in) != 16 || u.Uint64(in) != 47 || u.Uint32(in[8:]) >= 8192 || int(u.Uint32(in[12:])) != len(out) {
					t.Fatal("read ABI")
				}
				copy(out, bytes.Repeat([]byte{1}, len(out)))
				if fault == "length" {
					return len(out) - 1, nil
				}
			default:
				t.Fatal("unknown control")
			}
			return len(out), nil
		}
		view := &captureView{metrics: captureMetrics{Mode: "usn_journal"}, layout: map[string]any{}}
		view.track(context.Background(), kernelChanges{call, "C", 1 << 30})
		item, ok := view.layout["kernel_cbt:C"].(map[string]any)
		if ok != (fault == "") || ok && item["dirty_blocks"] != 8192 || view.metrics.Mode != "usn_journal" {
			t.Fatal(fault, item, view.metrics)
		}
	}
}
