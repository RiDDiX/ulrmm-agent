// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"context"
	"crypto/sha1"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func init() { nativeDriver = driverOS{inspect: macDriverState, sync: macTrust} }
func macContains(ctx context.Context, c *x509.Certificate) bool {
	out, e := captureCommand(ctx, "/usr/bin/security", "find-certificate", "-a", "-Z", "-c", c.Subject.CommonName, systemKeychain)
	return e == nil && strings.Contains(strings.ToLower(out), certID(c))
}
func macDriverState(ctx context.Context, dir string, t *driverTrust) map[string]string {
	h := map[string]string{"sync": "unassigned", "cbt": "stage1", "secure_boot": "unsupported"}
	if t != nil {
		h["sync"] = "missing"
		chain, err := t.certificates()
		if err == nil && macContains(ctx, chain[2]) {
			h["root"] = t.Root
			h["publisher"] = certID(chain[0])
			h["sync"] = "ready"
		}
	}
	if os.Geteuid() != 0 {
		h["diagnostic"] = "System Keychain requires root"
		h["sync"] = "blocked"
	}
	return h
}
func macTrust(ctx context.Context, dir string, t *driverTrust, add bool) error {
	if os.Geteuid() != 0 {
		return errors.New("System Keychain requires root")
	}
	chain, e := t.certificates()
	if e != nil {
		return e
	}
	cert := chain[2]
	if macContains(ctx, cert) == add {
		return nil
	}
	if !add {
		// security delete-certificate uses the keychain's SHA-1 lookup identifier.
		_, e = captureCommand(ctx, "/usr/bin/security", "delete-certificate", "-t", "-Z", fmt.Sprintf("%X", sha1.Sum(cert.Raw)), systemKeychain)
		return e
	}
	path := filepath.Join(dir, "root.pem")
	if e = writeFileSynced(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0600); e != nil {
		return e
	}
	defer os.Remove(path)
	_, e = captureCommand(ctx, "/usr/bin/security", "add-trusted-cert", "-d", "-r", "trustRoot", "-p", "codeSign", "-k", systemKeychain, path)
	return e
}
