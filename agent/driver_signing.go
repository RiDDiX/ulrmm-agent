// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type driverTrust struct{ Root, Chain string }
type activation struct {
	ID, Manifest, Signature, Platform, Arch string
	Watchdog                                int
	AllowTest                               bool `json:"allow_unsigned_or_test_signed_kernel_driver"`
}
type signedDriver struct {
	Size                 int64
	SHA256, Method, File string
}
type activationReport struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}
type driverCommand struct {
	Trust      *driverTrust
	Activation *activation
}
type driverOS struct {
	inspect func(context.Context, string, *driverTrust) map[string]string
	sync    func(context.Context, string, *driverTrust, bool) error
	prepare func(context.Context, string, string, *x509.Certificate) error
	install func(context.Context, string) error
	health  func(context.Context) error
	disable func(context.Context) error
	plan    string
}

var nativeDriver driverOS

func certID(cert *x509.Certificate) string { return fmt.Sprintf("%x", sha256.Sum256(cert.Raw)) }

func (t *driverTrust) certificates() ([]*x509.Certificate, error) {
	var chain []*x509.Certificate
	rest := []byte(t.Chain)
	for len(rest) > 0 {
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return nil, errors.New("invalid trust chain")
		}
		c, e := x509.ParseCertificate(block.Bytes)
		if e != nil {
			return nil, e
		}
		chain = append(chain, c)
		rest = next
	}
	if len(chain) != 3 || certID(chain[2]) != t.Root || chain[0].IsCA || chain[0].KeyUsage&x509.KeyUsageDigitalSignature == 0 || chain[2].CheckSignatureFrom(chain[2]) != nil {
		return nil, errors.New("invalid code signing anchor")
	}
	return chain, nil
}
func (t *driverTrust) validate() (*x509.Certificate, error) {
	if t == nil {
		return nil, errors.New("missing trust anchor")
	}
	chain, e := t.certificates()
	if e != nil {
		return nil, e
	}
	roots, ca := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(chain[2])
	ca.AddCert(chain[1])
	_, e = chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: ca, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}})
	if e != nil {
		return nil, errors.New("publisher chain expired or invalid")
	}
	return chain[0], nil
}
func (cmd activation) verify(trust *driverTrust, platform, arch string, host map[string]string) (signedDriver, *x509.Certificate, error) {
	var doc signedDriver
	leaf, e := trust.validate()
	if e != nil {
		return doc, nil, e
	}
	if host["sync"] != "ready" || host["root"] != trust.Root || host["publisher"] != certID(leaf) {
		return doc, nil, errors.New("publisher is not installed")
	}
	key, ok := leaf.PublicKey.(*rsa.PublicKey)
	sig, e := base64.StdEncoding.DecodeString(cmd.Signature)
	h := sha256.Sum256([]byte(cmd.Manifest))
	if !ok || e != nil || rsa.VerifyPKCS1v15(key, crypto.SHA256, h[:], sig) != nil || json.Unmarshal([]byte(cmd.Manifest), &doc) != nil || doc.Size < 1 || doc.Size > 128<<20 || len(doc.SHA256) != 64 {
		return doc, nil, errors.New("invalid signed driver manifest")
	}
	if platform != cmd.Platform || arch != cmd.Arch || len(cmd.ID) != 36 || cmd.Watchdog < 30 || cmd.Watchdog > 3600 {
		return doc, nil, errors.New("driver target or watchdog mismatch")
	}
	if err := driverPolicy(platform, doc.Method, host, cmd.AllowTest); err != nil {
		return doc, nil, err
	}
	return doc, leaf, nil
}
func driverPolicy(platform, method string, host map[string]string, opt bool) error {
	switch platform {
	case "windows":
		// Microsoft submissions still require native kernel-policy and catalog verification.
		if method == "microsoft" || method == "manifest" && opt && host["secure_boot"] == "off" && host["testsigning"] == "on" {
			return nil
		}
		return errors.New("Microsoft kernel approval required or explicit test policy on an existing compatible test host. Secure Boot and test signing unchanged")
	case "linux":
		if method == "pkcs7" && (host["secure_boot"] == "off" || host["mok"] == "enrolled") {
			return nil
		}
		return errors.New("signed Linux module and verified MOK enrollment required")
	}
	return errors.New("kernel activation unsupported")
}
func stageDriver(dir string, doc signedDriver, r io.Reader) error {
	tmp, e := os.CreateTemp(dir, "input-")
	if e != nil {
		return e
	}
	defer os.Remove(tmp.Name())
	digest := sha256.New()
	n, e := io.Copy(io.MultiWriter(tmp, digest), io.LimitReader(r, doc.Size+1))
	e = errors.Join(e, tmp.Sync(), tmp.Close())
	if e != nil || n != doc.Size || fmt.Sprintf("%x", digest.Sum(nil)) != doc.SHA256 {
		return errors.New("driver SHA-256 or size mismatch")
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, "package"))
}

const pendingDriver = "pending_driver_activation"
const driverOutbox = "driver-result.json"
const driverFallback = "stage1"
const driverAnchor = "managed-chain.json"

type rollbackPlan struct{ ID, Plan string }

func (a *Agent) driverDir() string {
	return filepath.Join(filepath.Dir(a.backupSpool()), "driver-signing")
}
func (a *Agent) stageTwoAllowed() bool {
	for _, file := range []string{driverFallback, pendingDriver} {
		if _, e := os.Lstat(filepath.Join(a.driverDir(), file)); !os.IsNotExist(e) {
			return false
		}
	}
	return true
}
func persistDriver(dir, file string, data any) error {
	if e := saveState(filepath.Join(dir, file), data); e != nil {
		return e
	}
	return syncDir(dir)
}
func removeDriverFile(dir, name string) error {
	if e := os.Remove(filepath.Join(dir, name)); e != nil && !os.IsNotExist(e) {
		return e
	}
	return syncDir(dir)
}
func driverRead(dir, name string, value any) error {
	data, e := os.ReadFile(filepath.Join(dir, name))
	if e != nil {
		return e
	}
	return json.Unmarshal(data, value)
}

func fallbackMode(platform string) string {
	if platform == "windows" {
		return "stage1_usn_vss"
	}
	if platform == "linux" {
		return "stage1_lvm_btrfs_zfs"
	}
	return "stage1"
}

func refuseDriver(dir, id, why, status string) error {
	report := activationReport{id, status, clip(why, 210) + " / " + fallbackMode(runtime.GOOS)}
	if e := persistDriver(dir, driverFallback, report); e != nil {
		return e
	}
	return persistDriver(dir, driverOutbox, report)
}

// Replay this before any network operation, even with no connection to the server.
// A failed disable keeps the marker for another attempt on the next service tick.
func (ops driverOS) rollback(dir, reason string) error {
	var plan rollbackPlan
	err := driverRead(dir, pendingDriver, &plan)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || plan.Plan != ops.plan || ops.disable == nil {
		return errors.New("invalid driver rollback marker")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	err = ops.disable(ctx)
	if err != nil {
		reason += ". Disable incomplete, retrying"
	}
	if e := refuseDriver(dir, plan.ID, reason, "rollback"); e != nil {
		return e
	}
	if err != nil {
		return err
	}
	return removeDriverFile(dir, pendingDriver)
}

type driverAck func(context.Context, activationReport) error

func (ops driverOS) healthy(ctx context.Context) bool {
	done := make(chan error, 1)
	go func() { done <- ops.health(ctx) }()
	select {
	case <-ctx.Done():
		return false
	case err := <-done:
		return err == nil && ctx.Err() == nil
	}
}
func (ops driverOS) activate(ctx context.Context, dir, folder, id string, ack driverAck) error {
	if e := persistDriver(dir, pendingDriver, rollbackPlan{id, ops.plan}); e != nil {
		return e
	}
	reason := "driver installation failed"
	if ops.install(ctx, folder) == nil {
		reason = "driver health check failed"
		if ops.healthy(ctx) {
			reason = "driver stabilization or heartbeat timed out"
			select {
			case <-ctx.Done():
			case <-time.After(2 * time.Second):
				if ops.healthy(ctx) && ack(ctx, activationReport{id, "healthy", "Two health checks and agent heartbeat"}) == nil && ctx.Err() == nil {
					if err := removeDriverFile(dir, driverFallback); err == nil {
						return removeDriverFile(dir, pendingDriver)
					}
				}
			}
		}
	}
	return ops.rollback(dir, reason)
}
func (a *Agent) driverRequest(ctx context.Context, path string, body any, command *driverCommand) error {
	r, e := a.rClient.R().SetContext(ctx).SetBody(body).Post(path)
	if e != nil {
		return e
	}
	if command == nil && r.StatusCode() == 204 {
		return nil
	}
	if command != nil && r.StatusCode() == 200 && r.Header().Get(imagingOpened) == "1" {
		return json.Unmarshal(r.Body(), command)
	}
	return fmt.Errorf("driver request refused (%d)", r.StatusCode())
}
func (a *Agent) driverDownload(ctx context.Context, path, dir, id string, doc signedDriver) error {
	r, e := a.streamGet(ctx, path, "id", id)
	if e != nil {
		return errors.New("driver download failed")
	}
	defer r.RawBody().Close()
	if r.StatusCode() != 200 || r.RawResponse.Request.URL.String() != r.Request.RawRequest.URL.String() {
		return errors.New("driver release refused")
	}
	return stageDriver(dir, doc, r.RawBody())
}
func (ops driverOS) reconcile(ctx context.Context, dir string, old, next *driverTrust) error {
	if next != nil {
		if _, err := next.validate(); err != nil {
			return err
		}
	}
	if old != nil && (next == nil || *old != *next) {
		if e := ops.sync(ctx, dir, old, false); e != nil {
			return e
		}
		if e := removeDriverFile(dir, driverAnchor); e != nil {
			return e
		}
	}
	if next == nil {
		return nil
	}
	if old == nil || *old != *next {
		// Write ownership before importing so a crash can be reconciled or revoked.
		if e := persistDriver(dir, driverAnchor, next); e != nil {
			return e
		}
	}
	return ops.sync(ctx, dir, next, true)
}
func (a *Agent) driverPoll(ops driverOS) error {
	dir := a.driverDir()
	if e := privateDriverDir(dir); e != nil {
		return e
	}
	rollbackErr := ops.rollback(dir, "unconfirmed activation after restart")
	origin, e := url.Parse(a.BaseURL)
	if e != nil || origin.Scheme != "https" || origin.Host == "" || !a.registered() {
		return rollbackErr
	}
	path := fmt.Sprintf("/api/v3/%s/imaging/drivers/", a.AgentID)
	ack := func(ctx context.Context, report activationReport) error {
		return a.driverRequest(ctx, path, report, nil)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	var message activationReport
	if err := driverRead(dir, driverOutbox, &message); err == nil {
		a.Logger.Warnf("Driver %s %s: %s", message.ID, message.Status, message.Detail)
		if err = ack(ctx, message); err != nil {
			return err
		}
		if err = removeDriverFile(dir, driverOutbox); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if rollbackErr != nil {
		return rollbackErr
	}
	var old *driverTrust
	if e = driverRead(dir, driverAnchor, &old); e != nil && !os.IsNotExist(e) {
		return e
	}
	host := ops.inspect(ctx, dir, old)
	if driverRead(dir, driverFallback, &message) == nil {
		host["cbt"] = fallbackMode(runtime.GOOS)
		host["diagnostic"] = message.Detail
	}
	var command driverCommand
	if e = a.driverRequest(ctx, path, host, &command); e != nil {
		return e
	}
	cmd := command.Activation
	if cmd == nil {
		if command.Trust != nil && old != nil && *old == *command.Trust && host["sync"] == "ready" {
			return nil
		}
		return ops.reconcile(ctx, dir, old, command.Trust)
	}
	block := func(why string) error {
		a.Logger.Warnf("Driver %s blocked: %s / %s", cmd.ID, why, fallbackMode(runtime.GOOS))
		return refuseDriver(dir, cmd.ID, why, "blocked")
	}
	if old == nil || command.Trust == nil || *old != *command.Trust || ops.prepare == nil {
		return block("no locally enrolled publisher")
	}
	doc, leaf, e := cmd.verify(old, runtime.GOOS, runtime.GOARCH, host)
	if e != nil {
		return block(e.Error())
	}
	if imagingBusy.Load() || updateRunning.Load() {
		return block("backup or agent update in progress")
	}
	work, stop := context.WithTimeout(context.Background(), time.Duration(cmd.Watchdog)*time.Second)
	defer stop()
	stage, e := os.MkdirTemp(dir, "activation-")
	if e != nil {
		return block("cannot create private staging folder")
	}
	defer os.RemoveAll(stage)
	if e = a.driverDownload(work, path, stage, cmd.ID, doc); e != nil {
		return block(e.Error())
	}
	if e = ops.prepare(work, stage, doc.Method, leaf); e != nil {
		return block(e.Error())
	}
	return ops.activate(work, dir, stage, cmd.ID, ack)
}
func (a *Agent) driverLoop() {
	for {
		a.guard("DriverSigning", func() {
			if err := a.driverPoll(nativeDriver); err != nil {
				a.Logger.Warnln("Driver signing:", err)
			}
		})
		delay := 2 * time.Minute
		if _, err := os.Stat(filepath.Join(a.driverDir(), driverOutbox)); err == nil {
			delay = time.Second * 10
		}
		time.Sleep(delay)
	}
}
func privateDriverDir(dir string) error {
	if !filepath.IsAbs(dir) || strings.TrimSpace(dir) == "" {
		return errors.New("invalid signing directory")
	}
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	fi, e := os.Lstat(dir)
	if e != nil || !fi.IsDir() || fi.Mode().Perm()&0077 != 0 && runtime.GOOS != "windows" || !driverOwnerOK(dir, fi) {
		return errors.New("insecure driver directory")
	}
	return nil
}
