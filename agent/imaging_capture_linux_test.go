// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCaptureLinuxBitmapValidation(t *testing.T) {
	for _, s := range []string{"", "Filesystem state: clean\nBlock count: 100\nBlock size: 1024\nFree blocks: 1\n  Free blocks: 2-101", "Filesystem state: dirty\nBlock count: 1\nBlock size: 4096"} {
		if _, e := extFree(s, 1<<20); e == nil {
			t.Error("accepted invalid allocation map")
		}
	}
	for _, r := range []freeRanges{{{2, 5}, {4, 7}}, {{5, 4}}, {{-1, 4}}} {
		if _, e := r.checked(0, 8); e == nil {
			t.Error("invalid free ranges")
		}
	}
	a := testUpdateAgent()
	a.ProgramDir = t.TempDir()
	rec := newRecord("lvm")
	rec.Target = "/dev/vg/unrelated"
	if dropLinux(t.Context(), a, rec) == nil {
		t.Fatal("accepted foreign target")
	}
}

// Run only inside a dedicated loopback lab. The harness owns its mounts,
// supplies the source and checks the resulting files after this process exits.
func TestCaptureLinuxLoopLab(t *testing.T) {
	dir := os.Getenv("ULRMM_LOOP_LAB")
	if dir == "" {
		t.Skip("requires isolated loopback fixture")
	}
	a := testUpdateAgent()
	a.ProgramDir = dir
	o := captureOptions{Mode: os.Getenv("CAPTURE_MODE"), Source: os.Getenv("CAPTURE_SOURCE"), Encryption: os.Getenv("CAPTURE_CIPHER"), Freeze: os.Getenv("CAPTURE_FREEZE") == "yes", SnapshotMiB: 64}
	if o.Mode == "reap" {
		if e := snapshotProvider.Reap(context.Background(), a); e != nil {
			t.Fatal(e)
		}
		return
	}
	r := bareRun(a, imagingClaim{Storage: testStorage(), Capture: o})
	start := time.Now()
	view, e := r.startSnapshot(t.Context())
	if e != nil {
		t.Fatal(e)
	}
	ms := time.Since(start).Milliseconds()
	defer view.Close()
	if os.Getenv("CAPTURE_KILL") == "yes" {
		if e = os.WriteFile(filepath.Join(dir, "active"), []byte(r.metrics.Engine), 0600); e != nil {
			t.Fatal(e)
		}
		time.Sleep(time.Minute)
		t.Fatal("SIGKILL not delivered")
	}
	f, e := os.Create(filepath.Join(dir, "restored"))
	if e != nil {
		t.Fatal(e)
	}
	n, e := io.CopyBuffer(struct{ io.Writer }{f}, view, make([]byte, imagingBlock))
	if e != nil {
		t.Fatal(e)
	}
	if e = f.Close(); e != nil {
		t.Fatal(e)
	}
	v := view.(*captureView)
	if e = v.Finish(); e != nil {
		t.Fatal(e)
	}
	if e = v.Close(); e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(v.layout)
	if e = os.WriteFile(filepath.Join(dir, "layout.json"), b, 0600); e != nil {
		t.Fatal(e)
	}
	fmt.Printf("engine=%s cbt=%s fallback=%q snapshot_ms=%d size=%d skipped=%d\n", r.metrics.Engine, r.metrics.Mode, r.metrics.Reason, ms, n, r.skipped.Load())
}

func TestCaptureBlksnapCursor(t *testing.T) {
	const info = "generation_id=01234567-89ab-cdef-0123-456789abcdef\nblock_size=4096\nblock_count=786432\ndevice_capacity=3221225472\nchanges_number=9"
	if c, e := parseBlksnap(info); e != nil || c.Change != 9 || c.Count != 786432 {
		t.Fatal(c, e)
	}
	for _, s := range []string{"", info + "\nchanges_number=256", info + "\nblock_count=33554433", info + "\ngeneration_id=bad"} {
		if _, e := parseBlksnap(s); e == nil {
			t.Fatal("invalid blksnap change map")
		}
	}
}
