// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

const testPoint = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0"

func vssTestJob() map[string]any {
	return map[string]any{"v": 1, "point": testPoint, "approved": map[string]any{"method": windowsVSSMethod, "include": []string{`\\?\Volume{c}\`}},
		"exclude_paging_files": true, "priority": "background", "vss_writer_failure": "warn",
		"file_check_seed": strings.Repeat("0f", 16), "file_check_count": 32, "events_handle": 1234}
}

func TestJobDocumentRefusals(t *testing.T) {
	line, _ := json.Marshal(vssTestJob())
	j, err := parseVSSJob(line, testPoint)
	if err != nil || j.Approved.Include[0] != `\\?\Volume{c}\` || !j.ExcludePagingFiles || j.EventsHandle != 1234 || j.FileCheckCount != 32 {
		t.Fatalf("valid job: %+v, %v", j, err)
	}
	for name, change := range map[string]func(map[string]any){
		"version":      func(m map[string]any) { m["v"] = 2 },
		"point":        func(m map[string]any) { m["point"] = "1b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0" },
		"no uuid":      func(m map[string]any) { m["point"] = "../x" },
		"short seed":   func(m map[string]any) { m["file_check_seed"] = strings.Repeat("0f", 15) },
		"upper seed":   func(m map[string]any) { m["file_check_seed"] = strings.Repeat("0F", 16) },
		"count 0":      func(m map[string]any) { m["file_check_count"] = 0 },
		"count 65":     func(m map[string]any) { m["file_check_count"] = 65 },
		"other method": func(m map[string]any) { m["approved"] = map[string]any{"method": "windows-wbadmin-tar-v1"} },
		"no events":    func(m map[string]any) { delete(m, "events_handle") },
	} {
		m := vssTestJob()
		change(m)
		line, _ := json.Marshal(m)
		if _, err := parseVSSJob(line, testPoint); err == nil || err.Error() != "imaging-stream needs a valid backup job on stdin" {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := parseVSSJob([]byte("not json"), testPoint); err == nil {
		t.Error("accepted a line that is no JSON")
	}
	// the run settings travel only in the job
	r := bareRun(testUpdateAgent(), imagingClaim{Run: "r", FileCheckSeed: strings.Repeat("ab", 16)})
	r.claim.RunConfig.ExcludePagingFiles, r.claim.RunConfig.VSSWriterFailure = true, "fail"
	j = vssJobFor(ImagingCapability{Method: windowsVSSMethod, JobID: testPoint, Priority: "normal", run: r})
	if j.V != 1 || j.Point != testPoint || j.FileCheckSeed != r.claim.FileCheckSeed || j.FileCheckCount != 32 || !j.ExcludePagingFiles ||
		j.WriterFailure != "fail" || j.Priority != "normal" || j.Approved.Method != windowsVSSMethod {
		t.Fatalf("job of a run: %+v", j)
	}
}

func TestEventParsing(t *testing.T) {
	for _, line := range []string{
		`{"e": "step", "step": "snapshot"}`,
		`{"e": "log", "line": "GatherWriterMetadata took 0.8 s."}`,
		`{"e": "warn", "code": "vss", "detail": "VSS writer System Writer failed: FAILED_AT_FREEZE."}`,
		`{"e": "snapshot", "set": "{guid}", "writers": [{"name": "System Writer", "state": "STABLE", "failure": ""}]}`,
		`{"e": "step", "step": "transfer", "expected_bytes": 68719476736}`,
		`{"e": "trailer", "layout": {"offset": 0, "size": 10}, "filecheck": {"offset": 20, "size": 5}, "report": {"offset": 30, "size": 7}}`,
	} {
		if _, err := parseVSSEvent([]byte(line)); err != nil {
			t.Errorf("%s: %v", line, err)
		}
	}
	e, _ := parseVSSEvent([]byte(`{"e": "step", "step": "transfer", "expected_bytes": 68719476736}`))
	if e.ExpectedBytes == nil || *e.ExpectedBytes != 68719476736 {
		t.Fatalf("expected bytes %+v", e)
	}
	for _, line := range []string{
		`{"e": "step", "step": "verify"}`,
		`{"e": "step", "step": "transfer", "expected_bytes": -1}`,
		`{"e": "exit"}`,
		`{"e": "warn", "detail": "no code"}`,
		`{"e": "trailer", "layout": {"offset": 0, "size": 10}, "filecheck": {"offset": 20, "size": 5}}`,
		`{"e": "trailer", "layout": {"offset": 0, "size": 0}, "filecheck": {"offset": 20, "size": 5}, "report": {"offset": 30, "size": 7}}`,
		`{"e": "trailer", "layout": {"offset": -1, "size": 1}, "filecheck": {"offset": 20, "size": 5}, "report": {"offset": 30, "size": 7}}`,
		`{"e": "log", "line": "` + strings.Repeat("x", vssEventMax) + `"}`,
		`[1]`,
	} {
		if _, err := parseVSSEvent([]byte(line)); err == nil {
			t.Errorf("accepted %.80s", line)
		}
	}
}

func TestHRESULTMapping(t *testing.T) {
	for code, lost := range map[uint32]bool{433: true, 21: true, 55: true, 0x80042308: true, 38: false, 5: false, 0x80042316: false} {
		if vssLost(code) != lost {
			t.Errorf("%#x: lost %v", code, !lost)
		}
	}
	if got := vssLostText("C:"); got != "The snapshot of C: was lost; the shadow storage is too small. Raise its limit." {
		t.Fatal(got)
	}
	if vssHR(0x80042316) != "VSS_E_SNAPSHOT_SET_IN_PROGRESS" || vssHR(0x80042308) != "VSS_E_OBJECT_NOT_FOUND" || vssHR(0x8004FFFF) != "0x8004FFFF" {
		t.Fatal("HRESULT names")
	}
	writers := []vssWriter{{"Task Scheduler Writer", "STABLE", ""}, {"System Writer", vssWriterStateName(9), "VSS_E_WRITER_NOT_RESPONDING"},
		{"WMI Writer", vssWriterStateName(5), ""}}
	warns, err := vssWriterFailures(writers, "warn")
	if err != nil || len(warns) != 1 || warns[0] != "VSS writer System Writer failed: FAILED_AT_FREEZE." {
		t.Fatalf("warn: %v %v", warns, err)
	}
	if _, err := vssWriterFailures(writers, "fail"); err == nil || err.Error() != "VSS writer System Writer failed: FAILED_AT_FREEZE." {
		t.Fatalf("fail: %v", err)
	}
	if vssWriterStateName(99) != "STATE_99" {
		t.Fatal("unknown writer state")
	}
}

func TestCapabilitySelection(t *testing.T) {
	ready := vssCapability(testHost())
	probed := 0
	wb := func(ready bool) func() ImagingCapability {
		return func() ImagingCapability {
			probed++
			return ImagingCapability{Method: windowsImagingMethodName, Ready: ready}
		}
	}
	if primary, all := vssSelect(ready, wb(true)); probed != 0 || primary.Method != windowsVSSMethod || len(all) != 1 {
		t.Fatalf("ready VSS: probed wbadmin %d times, %+v", probed, all)
	}
	h := testHost()
	h.UEFI = false
	off := vssCapability(h)
	if primary, all := vssSelect(off, wb(true)); probed != 1 || primary.Method != windowsImagingMethodName || len(all) != 2 || all[0].Method != windowsVSSMethod {
		t.Fatalf("wbadmin ready: %+v", all)
	}
	if primary, all := vssSelect(off, wb(false)); primary.Method != windowsVSSMethod || len(all) != 2 || all[1].Method != windowsImagingMethodName {
		t.Fatalf("neither ready: %+v", primary)
	}
}

const windowsImagingMethodName = "windows-wbadmin-tar-v1"

func TestVSSCapabilityRules(t *testing.T) {
	c := vssCapability(testHost())
	if !c.Ready || c.Reason != vssReadyText || c.SourceID != testSysDisk || c.Size != 64*mib || c.SectorSize != 512 || c.Encryption != "unencrypted" ||
		c.DeviceUUID != "4c4c4544-0034-3510-8052-b4c04f4d4e32" || c.MinTargetSize != 55*mib+33*512 || c.BootMode != "uefi" || c.Scope != vssScope {
		t.Fatalf("capability %+v", c)
	}
	kinds := map[string]string{}
	for _, v := range c.Volumes {
		kinds[v.ID] = v.Kind + ":" + v.Reason
		if v.Consistency != "vss-snapshot" {
			t.Fatalf("%+v", v)
		}
	}
	if kinds[`\\?\Volume{esp}\`] != "system:" || kinds[`\\?\Volume{re}\`] != "system:" || kinds[`\\?\Volume{d}\`] != "extra:" || c.Volumes[0].Kind != "system" {
		t.Fatalf("kinds %v", kinds)
	}
	unsupported := func(change func(*vssHost), reason string) {
		t.Helper()
		h := testHost()
		change(&h)
		for _, v := range vssCapability(h).Volumes {
			if v.ID == `\\?\Volume{d}\` && (v.Kind != "unsupported" || v.Reason != reason) {
				t.Errorf("%s: %+v", reason, v)
			}
		}
	}
	unsupported(func(h *vssHost) { h.Volumes[3].Mount = "" }, "Assign a drive letter to select this volume.")
	unsupported(func(h *vssHost) { h.Volumes[3].Fixed = false }, "Only fixed local volumes can be backed up.")
	unsupported(func(h *vssHost) { h.Volumes[3].Extents = append(h.Volumes[3].Extents, vssExtent{0, 60 * mib, mib}) }, "Spanned or Storage Spaces volumes are not supported.")
	unsupported(func(h *vssHost) { h.Volumes[3].BitLocker = true }, "BitLocker protects D:. Backups of BitLocker volumes need backup encryption, which follows in a later release. Fully decrypt the volume to back it up.")
	unsupported(func(h *vssHost) { h.Disks[1].Style, h.Disks[1].ID = "mbr", "mbr-1a2b3c4d" }, "Only volumes on GPT disks can be backed up.")
	// the rules in their order: the first that fails is the reason
	for _, r := range []struct {
		change func(*vssHost)
		reason string
	}{
		{func(h *vssHost) { h.Arch = "386"; h.Build = 1 }, "Windows image backup needs the 64-bit agent."},
		{func(h *vssHost) { h.Build = 22631; h.UEFI = false }, "Windows build 22631 is older than the first supported build 26100."},
		{func(h *vssHost) { h.UEFI = false; h.Disks[0].Style = "mbr" }, "Windows image backup needs UEFI firmware."},
		{func(h *vssHost) { h.Disks[0].Style = "mbr"; h.Volumes[1].FS = "ReFS" }, "The Windows system disk must use GPT."},
		{func(h *vssHost) { h.Disks[0].Parts = h.Disks[0].Parts[1:] }, "The Windows system disk has no EFI system partition."},
		{func(h *vssHost) {
			h.Disks[0].Parts = append(h.Disks[0].Parts, vssPart{gptESPType, 56 * mib, mib})
			h.Volumes[1].FS = "ReFS"
		}, "The Windows system disk has more than one EFI system partition."},
		{func(h *vssHost) { h.Volumes[1].FS = "ReFS" }, "The Windows volume must use NTFS."},
		{func(h *vssHost) { h.Volumes[2].BitLocker = true; h.Requester = false }, "BitLocker protects " + `\\?\Volume{re}\` + ". Backups of BitLocker volumes need backup encryption, which follows in a later release. Fully decrypt the volume to back it up."},
		{func(h *vssHost) { h.DeviceUUID = "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF" }, "Windows did not return usable disk and device identity."},
		{func(h *vssHost) { h.Disks[0].SectorSize = 520 }, "Windows did not return usable disk and device identity."},
		// the recovery partition ends inside the area of the backup table
		{func(h *vssHost) { h.Disks[0].Parts[4].Length = 64*mib - 10*512 - 49*mib }, "Windows did not return usable disk and device identity."},
		{func(h *vssHost) { h.Requester = false }, "The VSS requester interface is unavailable."},
	} {
		h := testHost()
		r.change(&h)
		if c := vssCapability(h); c.Ready || c.Reason != r.reason {
			t.Errorf("want %q, got %q", r.reason, c.Reason)
		}
	}
	for _, id := range []string{"FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF", "00000000-0000-0000-0000-000000000000", "To be filled by O.E.M.", ""} {
		h := testHost()
		h.DeviceUUID = id
		if c := vssCapability(h); c.Ready || c.DeviceUUID != "" {
			t.Errorf("placeholder %q: ready %v, device_uuid %q", id, c.Ready, c.DeviceUUID)
		}
	}
	h := testHost()
	h.Volumes[1].BitLocker = true
	if c := vssCapability(h); c.Encryption != "bitlocker" || imagingBitLockerCheck(h).State != "missing" || !imagingBitLockerCheck(h).Blocking ||
		imagingBitLockerCheck(h).Fix != "Fully decrypt the volume, or wait for backup encryption." || imagingBitLockerCheck(testHost()).State != "ok" {
		t.Fatalf("BitLocker on C: %+v", c)
	}
	if p := imagingBitLockerProviderCheck(false); p.State != "manual" || p.Blocking || p.Detail != "The BitLocker WMI provider is not installed; the volume signature is used instead." {
		t.Fatalf("provider %+v", p)
	}
}

func TestVSSPreflight(t *testing.T) {
	current := vssCapability(testHost())
	approved := current
	approved.Include = []string{`\\?\Volume{c}\`, `\\?\Volume{esp}\`, `\\?\Volume{re}\`, `\\?\Volume{d}\`}
	vols, err := vssPreflight(approved, current)
	if err != nil || len(vols) != 4 || vols[3].Mount != "D:" || vols[0].Kind != "system" {
		t.Fatalf("%+v %v", vols, err)
	}
	missingSystem := approved
	missingSystem.Include = approved.Include[1:]
	if _, err := vssPreflight(missingSystem, current); err == nil || err.Error() != "The backup source changed." {
		t.Fatalf("a system volume left out: %v", err)
	}
	other := approved
	other.SourceID = testExtraDisk
	if _, err := vssPreflight(other, current); err == nil || err.Error() != "The backup source changed." {
		t.Fatalf("other disk: %v", err)
	}
	h := testHost()
	h.Volumes[3].Mount = "F:"
	if _, err := vssPreflight(approved, vssCapability(h)); err == nil || err.Error() != "Selected volume D: is not mounted." {
		t.Fatalf("moved letter: %v", err)
	}
}

func TestVSSStreamEnd(t *testing.T) {
	loc := &vssLocation{Offset: 512, Size: 10}
	trailer := &vssEvent{E: "trailer", Layout: loc, FileCheck: loc, Report: loc}
	exit1, bad := errors.New("exit status 1"), errors.New("the backup child sent an invalid event")
	for _, c := range []struct {
		name    string
		waitErr error
		trailer *vssEvent
		bad     error
		stderr  string
		want    string
	}{
		{"clean", nil, trailer, nil, "", "EOF"},
		{"no trailer", nil, nil, nil, "", "imaging stream failed: the stream ended without its trailer"},
		{"bad exit", exit1, trailer, nil, "", "imaging stream failed: exit status 1"},
		{"bad event", nil, trailer, bad, "", "imaging stream failed: the backup child sent an invalid event"},
		{"stderr first", exit1, nil, bad, "The snapshot of C: was lost.", "imaging stream failed: The snapshot of C: was lost."},
		{"event before exit", exit1, nil, bad, "", "imaging stream failed: the backup child sent an invalid event"},
	} {
		seal, err := vssStreamEnd(c.waitErr, c.trailer, c.bad, c.stderr)
		if err == nil || err.Error() != c.want || (err == io.EOF) != (seal != nil) {
			t.Errorf("%s: %v, seal %v", c.name, err, seal)
		}
		if err == io.EOF && seal["layout"] != loc {
			t.Errorf("%s: seal %v", c.name, seal)
		}
	}
}

func TestVSSStopAfterTrailer(t *testing.T) {
	for _, step := range []string{"GatherWriterMetadata", "PrepareForBackup", "DoSnapshotSet", "GatherWriterStatus"} {
		if limit, stops := vssAsyncPlan(step); !stops || limit != vssAsyncDeadline {
			t.Errorf("%s: %v %v", step, limit, stops)
		}
	}
	limit, stops := vssAsyncPlan("BackupComplete")
	if stops || limit != vssCompleteDeadline {
		t.Fatalf("BackupComplete: %v %v", limit, stops)
	}
	if got := vssChildStopWait(false); got != vssStopWait {
		t.Errorf("stop before the trailer waits %v", got)
	}
	// the agent must not terminate the child before its BackupComplete bound
	if got := vssChildStopWait(true); got <= vssCompleteDeadline {
		t.Errorf("stop after the trailer waits %v", got)
	}
}

func TestVSSJoin(t *testing.T) {
	system, extra := ImagingVolume{ID: `\\?\Volume{re}\`, Kind: "system"}, ImagingVolume{ID: `\\?\Volume{d}\`, Mount: "D:", Kind: "extra"}
	for _, c := range []struct {
		v         ImagingVolume
		supported bool
		hr        uint32
		in        bool
		err       string
	}{
		{system, true, 0, true, ""},
		{extra, true, 0, true, ""},
		{system, false, vssNotSupported, false, ""},
		{system, true, 0x80042306, false, ""},
		{extra, false, vssNotSupported, false, "Volume D: cannot join the snapshot: VSS_E_VOLUME_NOT_SUPPORTED."},
		{extra, true, 0x80042312, false, "Volume D: cannot join the snapshot: VSS_E_MAXIMUM_NUMBER_OF_VOLUMES_REACHED."},
	} {
		in, err := vssJoin(c.v, c.supported, c.hr)
		if in != c.in || fmt.Sprint(err) != cmp.Or(c.err, "<nil>") {
			t.Errorf("%+v %v %#x: %v %v", c.v, c.supported, c.hr, in, err)
		}
	}
}

func TestPagingFilePlain(t *testing.T) {
	for _, c := range []struct {
		attributes, links uint32
		plain             bool
	}{
		{0x26, 1, true}, // hidden, system, archive
		{0x80, 1, true}, // normal
		{0x426, 1, false},
		{0x10, 1, false},
		{0x26, 2, false},
	} {
		if vssPagingPlain(c.attributes, c.links) != c.plain {
			t.Errorf("attributes %#x, %d links: plain %v", c.attributes, c.links, !c.plain)
		}
	}
}

func TestVSSMethodChecks(t *testing.T) {
	ran := 0
	probe := func(id string) func() imagingCheck {
		return func() imagingCheck { ran++; return imagingCheck{ID: id, State: "ok"} }
	}
	h := testHost()
	h.Volumes[1].BitLocker = true
	wb := ImagingCapability{Method: windowsImagingMethodName, Ready: true}
	if list := vssMethodChecks(wb, h, probe("win.shadow_storage")); len(list) != 0 || ran != 0 {
		t.Fatalf("older method primary: %+v, %d probes ran", list, ran)
	}
	ids := func(list []imagingCheck) []string {
		var out []string
		for _, c := range list {
			out = append(out, c.ID)
		}
		return out
	}
	vss := vssCapability(h)
	if got := ids(vssMethodChecks(vss, h, probe("win.shadow_storage"))); fmt.Sprint(got) != "[win.os_family win.bitlocker win.shadow_storage]" || ran != 1 {
		t.Fatalf("workstation: %v", got)
	}
	h.ProductType = 3
	if got := ids(vssMethodChecks(vss, h, probe("win.shadow_storage"))); fmt.Sprint(got) != "[win.os_family win.bitlocker win.bitlocker_provider win.shadow_storage]" {
		t.Fatalf("server: %v", got)
	}
}
