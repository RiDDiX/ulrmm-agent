// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	vssAsyncDeadline = 20 * time.Minute
	// BackupComplete runs after the trailer and a stop waits for it, so it has
	// a short bound of its own (the lab measured 6 to 9 s)
	vssCompleteDeadline = 2 * time.Minute
	vssStopWait         = 5 * time.Second
	// the child's exit after the trailer: BackupComplete, then Release
	vssExitWait = vssCompleteDeadline + time.Minute
)

const (
	vssMinBuild       = 26100
	vssFileCheckCount = 32
	vssScope          = "The Windows system disk with all its partitions and the selected volumes, read from one VSS snapshot."
	vssRecovery       = "Boot the ULRMM recovery media and restore the system disk to a blank disk with the same sector size and at least the shown size."
	vssReadyText      = "The Windows UEFI layout passed preflight; volumes are read from a VSS snapshot."
	vssVolumesMax     = 64
	vssJobMax         = 1 << 20
	vssEventMax       = 64 << 10
	gptESPType        = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
	gptMSRType        = "e3c9e316-0b5c-4db8-817d-f92df00215ae"
	gptRecoveryType   = "de94bba4-06d1-4d40-a16a-bfd50179d6ac"
	gptBasicType      = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"
)

// vssProvenBuilds are the builds with a recorded lab proof of the method.
var vssProvenBuilds = map[string][]uint32{"workstation": {26100, 26200}, "server": {26100}}

// vssHost is the Windows backup source as the APIs report it.
type vssHost struct {
	Arch        string
	Build       uint32
	ProductType byte
	UEFI        bool
	DeviceUUID  string
	Requester   bool
	// volume GUID path that holds %SystemRoot%
	SystemVolume string
	// the BitLocker WMI provider answered
	BitLockerProvider bool
	Disks             []vssDisk
	Volumes           []vssVolume
}

type vssDisk struct {
	Number uint32
	// gpt, mbr or raw
	Style string
	// the GPT disk GUID, or mbr-<signature> for an MBR disk
	ID         string
	Size       int64
	SectorSize int64
	// from the primary GPT header
	Entries, EntrySize int64
	Parts              []vssPart
}

type vssPart struct {
	Type           string
	Offset, Length int64
}

type vssVolume struct {
	ID        string
	Mount     string
	FS        string
	Fixed     bool
	Extents   []vssExtent
	Used      int64
	BitLocker bool
}

type vssExtent struct {
	Disk           uint32
	Offset, Length int64
}

func (h vssHost) disk(number uint32) *vssDisk {
	for i := range h.Disks {
		if h.Disks[i].Number == number {
			return &h.Disks[i]
		}
	}
	return nil
}

// systemDisk is the disk of the single extent of the %SystemRoot% volume.
func (h vssHost) systemDisk() (*vssDisk, *vssVolume) {
	i := slices.IndexFunc(h.Volumes, func(v vssVolume) bool { return strings.EqualFold(v.ID, h.SystemVolume) })
	if i < 0 || len(h.Volumes[i].Extents) != 1 {
		return nil, nil
	}
	return h.disk(h.Volumes[i].Extents[0].Disk), &h.Volumes[i]
}

func vssProductName(productType byte) string {
	if productType == 1 {
		return "workstation"
	}
	return "server"
}

func vssBitLockerText(name string) string {
	return "BitLocker protects " + name + ". Backups of BitLocker volumes need backup encryption, which follows in a later release. Fully decrypt the volume to back it up."
}

func vssVolumeName(v vssVolume) string { return cmp.Or(v.Mount, v.ID) }

var vssDeviceUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// vssCapability turns the host facts into the capability of the method;
// the reason is the first rule that fails.
func vssCapability(h vssHost) ImagingCapability {
	c := ImagingCapability{Method: windowsVSSMethod, Scope: vssScope, Recovery: vssRecovery, BootMode: "uefi", Encryption: "unencrypted"}
	// the server refuses a placeholder UUID in any entry, ready or not
	if id := strings.ToLower(h.DeviceUUID); vssDeviceUUID.MatchString(id) && id != "00000000-0000-0000-0000-000000000000" &&
		id != "ffffffff-ffff-ffff-ffff-ffffffffffff" {
		c.DeviceUUID = id
	}
	sys, sysVol := h.systemDisk()
	var locked string
	for _, v := range h.Volumes {
		iv := ImagingVolume{ID: v.ID, Mount: v.Mount, FS: v.FS, Used: v.Used, Consistency: "vss-snapshot"}
		for _, e := range v.Extents {
			iv.Size += e.Length
		}
		var d *vssDisk
		if len(v.Extents) == 1 {
			d = h.disk(v.Extents[0].Disk)
		}
		if d != nil {
			iv.Disk = d.ID
		}
		switch {
		case d != nil && sys != nil && d.Number == sys.Number:
			iv.Kind = "system"
			if v.BitLocker {
				c.Encryption = "bitlocker"
				locked = cmp.Or(locked, vssVolumeName(v))
			}
		case !v.Fixed:
			iv.Kind, iv.Reason = "unsupported", "Only fixed local volumes can be backed up."
		case len(v.Extents) != 1 || d == nil:
			iv.Kind, iv.Reason = "unsupported", "Spanned or Storage Spaces volumes are not supported."
		case v.Mount == "":
			iv.Kind, iv.Reason = "unsupported", "Assign a drive letter to select this volume."
		case v.BitLocker:
			iv.Kind, iv.Reason = "unsupported", vssBitLockerText(vssVolumeName(v))
		case d.Style != "gpt":
			iv.Kind, iv.Reason = "unsupported", "Only volumes on GPT disks can be backed up."
		default:
			iv.Kind = "extra"
		}
		c.Volumes = append(c.Volumes, iv)
	}
	slices.SortStableFunc(c.Volumes, func(a, b ImagingVolume) int {
		if (a.Kind == "system") != (b.Kind == "system") {
			if a.Kind == "system" {
				return -1
			}
			return 1
		}
		return cmp.Or(strings.Compare(a.Mount, b.Mount), strings.Compare(a.ID, b.ID))
	})
	if len(c.Volumes) > vssVolumesMax {
		c.Volumes = c.Volumes[:vssVolumesMax]
	}
	if sys != nil {
		c.SourceID, c.Size, c.SectorSize = sys.ID, sys.Size, int(sys.SectorSize)
		for _, p := range sys.Parts {
			c.MinTargetSize = max(c.MinTargetSize, p.Offset+p.Length)
		}
		if sys.SectorSize > 0 {
			c.MinTargetSize += (1 + (sys.Entries*sys.EntrySize+sys.SectorSize-1)/sys.SectorSize) * sys.SectorSize
		}
	}
	esp := 0
	for i := 0; sys != nil && i < len(sys.Parts); i++ {
		if sys.Parts[i].Type == gptESPType {
			esp++
		}
	}
	switch {
	case h.Arch != "amd64":
		c.Reason = "Windows image backup needs the 64-bit agent."
	case h.Build < vssMinBuild:
		c.Reason = fmt.Sprintf("Windows build %d is older than the first supported build %d.", h.Build, vssMinBuild)
	case !h.UEFI:
		c.Reason = "Windows image backup needs UEFI firmware."
	case sys == nil || sys.Style != "gpt":
		c.Reason = "The Windows system disk must use GPT."
	case esp == 0:
		c.Reason = "The Windows system disk has no EFI system partition."
	case esp > 1:
		c.Reason = "The Windows system disk has more than one EFI system partition."
	case sysVol.FS != "NTFS":
		c.Reason = "The Windows volume must use NTFS."
	case locked != "":
		c.Reason = vssBitLockerText(locked)
	case sys.SectorSize != 512 && sys.SectorSize != 4096 || sys.Size <= 0 || sys.Entries <= 0 || c.DeviceUUID == "" || c.MinTargetSize > c.Size:
		c.Reason = "Windows did not return usable disk and device identity."
	case !h.Requester:
		c.Reason = "The VSS requester interface is unavailable."
	default:
		c.Ready, c.Reason = true, vssReadyText
	}
	return c
}

// vssSelect: a ready VSS method is the only one; otherwise wbadmin is
// probed and reported beside it, primary when it is ready.
func vssSelect(vss ImagingCapability, wbadmin func() ImagingCapability) (ImagingCapability, []ImagingCapability) {
	if vss.Ready {
		return vss, []ImagingCapability{vss}
	}
	wb := wbadmin()
	if wb.Ready {
		return wb, []ImagingCapability{vss, wb}
	}
	return vss, []ImagingCapability{vss, wb}
}

// vssPreflight compares the approved source with the current one and
// returns the volumes to snapshot, the system volumes first.
func vssPreflight(approved, c ImagingCapability) ([]ImagingVolume, error) {
	if !c.Ready {
		return nil, errors.New(c.Reason)
	}
	changed := errors.New("The backup source changed.")
	if approved.Method != c.Method || approved.DeviceUUID != c.DeviceUUID || approved.SourceID != c.SourceID ||
		approved.Size != c.Size || approved.SectorSize != c.SectorSize {
		return nil, changed
	}
	var selected []ImagingVolume
	for _, v := range c.Volumes {
		if v.Kind != "system" {
			continue
		}
		if !slices.Contains(approved.Include, v.ID) {
			return nil, changed
		}
		selected = append(selected, v)
	}
	queued := map[string]string{}
	for _, v := range approved.Volumes {
		queued[v.ID] = v.Mount
	}
	for _, id := range approved.Include {
		i := slices.IndexFunc(c.Volumes, func(v ImagingVolume) bool { return v.ID == id })
		if i >= 0 && c.Volumes[i].Kind == "system" {
			continue
		}
		mount := cmp.Or(queued[id], id)
		if i < 0 || c.Volumes[i].Kind != "extra" || c.Volumes[i].Mount != queued[id] {
			return nil, fmt.Errorf("Selected volume %s is not mounted.", mount)
		}
		selected = append(selected, c.Volumes[i])
	}
	return selected, nil
}

// vssJob is the backup job the agent writes to the child's stdin.
type vssJob struct {
	V                  int               `json:"v"`
	Point              string            `json:"point"`
	Approved           ImagingCapability `json:"approved"`
	ExcludePagingFiles bool              `json:"exclude_paging_files"`
	Priority           string            `json:"priority"`
	WriterFailure      string            `json:"vss_writer_failure"`
	FileCheckSeed      string            `json:"file_check_seed"`
	FileCheckCount     int               `json:"file_check_count"`
	EventsHandle       uint64            `json:"events_handle"`
}

var vssSeed = regexp.MustCompile(`^[0-9a-f]{32}$`)

// vssJobFor is the child's job for a claimed VSS point; the agent adds the
// handle of the event pipe.
func vssJobFor(expected ImagingCapability) vssJob {
	j := vssJob{V: 1, Point: expected.JobID, Approved: expected, Priority: expected.Priority, FileCheckCount: vssFileCheckCount}
	if r := expected.run; r != nil {
		rc := r.claim.RunConfig
		j.ExcludePagingFiles, j.WriterFailure, j.FileCheckSeed = rc.ExcludePagingFiles, rc.VSSWriterFailure, r.claim.FileCheckSeed
	}
	return j
}

// parseVSSJob checks the job line against the point named on the command line.
func parseVSSJob(line []byte, point string) (vssJob, error) {
	var j vssJob
	err := json.Unmarshal(line, &j)
	if err != nil || j.V != 1 || !vssDeviceUUID.MatchString(j.Point) || j.Point != point || !vssSeed.MatchString(j.FileCheckSeed) ||
		j.FileCheckCount < 1 || j.FileCheckCount > 64 || j.Approved.Method != windowsVSSMethod || j.EventsHandle == 0 {
		return vssJob{}, errors.New("imaging-stream needs a valid backup job on stdin")
	}
	return j, nil
}

// vssEvent is one line of the child's event pipe.
type vssEvent struct {
	E             string       `json:"e"`
	Step          string       `json:"step,omitempty"`
	ExpectedBytes *int64       `json:"expected_bytes,omitempty"`
	Line          string       `json:"line,omitempty"`
	Code          string       `json:"code,omitempty"`
	Detail        string       `json:"detail,omitempty"`
	Set           string       `json:"set,omitempty"`
	Writers       []vssWriter  `json:"writers,omitempty"`
	Layout        *vssLocation `json:"layout,omitempty"`
	FileCheck     *vssLocation `json:"filecheck,omitempty"`
	Report        *vssLocation `json:"report,omitempty"`
}

func parseVSSEvent(line []byte) (vssEvent, error) {
	var e vssEvent
	if len(line) > vssEventMax || json.Unmarshal(line, &e) != nil {
		return e, errors.New("the backup child sent an invalid event")
	}
	located := func(l *vssLocation) bool { return l != nil && l.Offset >= 0 && l.Size > 0 }
	switch e.E {
	case "log", "snapshot":
		return e, nil
	case "warn":
		if e.Code == "vss" {
			return e, nil
		}
	case "step":
		if slices.Contains([]string{"snapshot", "scan", "transfer"}, e.Step) && (e.ExpectedBytes == nil || *e.ExpectedBytes >= 0) {
			return e, nil
		}
	case "trailer":
		if located(e.Layout) && located(e.FileCheck) && located(e.Report) {
			return e, nil
		}
	}
	return e, errors.New("the backup child sent an invalid event")
}

// vssStreamEnd decides the end of the child's stream: io.EOF with the seal
// fields only after a clean exit with the trailer and no invalid event;
// otherwise the child's last stderr line, the invalid event or the exit status.
func vssStreamEnd(waitErr error, trailer *vssEvent, bad error, stderr string) (map[string]any, error) {
	if waitErr == nil && trailer != nil && bad == nil {
		return map[string]any{"layout": trailer.Layout, "filecheck": trailer.FileCheck, "report": trailer.Report}, io.EOF
	}
	reason := stderr
	if reason == "" && bad != nil {
		reason = bad.Error()
	}
	if reason == "" && waitErr != nil {
		reason = waitErr.Error()
	}
	return nil, &imagingStreamError{cmp.Or(reason, "the stream ended without its trailer")}
}

// vssAsyncPlan is the deadline of one asynchronous VSS call and whether a
// stop cancels it. BackupComplete comes only after the trailer: a stop no
// longer cancels it, because a cancelled BackupComplete with AbortBackup
// leaves the snapshot set for about 6 minutes.
func vssAsyncPlan(step string) (time.Duration, bool) {
	if step == "BackupComplete" {
		return vssCompleteDeadline, false
	}
	return vssAsyncDeadline, true
}

// vssChildStopWait is how long the agent waits for the child to exit after a
// stop before it terminates it: after the trailer the child ends
// BackupComplete and releases the set first.
func vssChildStopWait(trailer bool) time.Duration {
	if trailer {
		return vssExitWait
	}
	return vssStopWait
}

// vssJoin places a volume after its join: in the set, a system volume read
// twice from the disk, or the error of an extra volume.
func vssJoin(v ImagingVolume, supported bool, hr uint32) (bool, error) {
	switch {
	case supported && hr == 0:
		return true, nil
	case v.Kind == "system":
		return false, nil
	}
	return false, fmt.Errorf("Volume %s cannot join the snapshot: %s.", cmp.Or(v.Mount, v.ID), vssHR(hr))
}

const (
	vssAttrDirectory    = 0x10
	vssAttrReparsePoint = 0x400
)

// vssPagingPlain: only a plain file with one name is left out; a link or a
// directory under a paging file's name could stand for another file's clusters.
func vssPagingPlain(attributes, links uint32) bool {
	return attributes&(vssAttrDirectory|vssAttrReparsePoint) == 0 && links <= 1
}

var vssHRNames = map[uint32]string{
	0x80042301: "VSS_E_BAD_STATE", 0x80042302: "VSS_E_UNEXPECTED", 0x80042306: "VSS_E_PROVIDER_VETO",
	0x80042308: "VSS_E_OBJECT_NOT_FOUND", 0x8004230C: "VSS_E_VOLUME_NOT_SUPPORTED",
	0x8004230E: "VSS_E_VOLUME_NOT_SUPPORTED_BY_PROVIDER", 0x8004230F: "VSS_E_UNEXPECTED_PROVIDER_ERROR",
	0x80042312: "VSS_E_MAXIMUM_NUMBER_OF_VOLUMES_REACHED", 0x80042316: "VSS_E_SNAPSHOT_SET_IN_PROGRESS",
	0x80042317: "VSS_E_MAXIMUM_NUMBER_OF_SNAPSHOTS_REACHED", 0x80042318: "VSS_E_WRITER_INFRASTRUCTURE",
	0x80042319: "VSS_E_WRITER_NOT_RESPONDING", 0x8004231F: "VSS_E_INSUFFICIENT_STORAGE",
	0x80042313: "VSS_E_FLUSH_WRITES_TIMEOUT", 0x80042314: "VSS_E_HOLD_WRITES_TIMEOUT",
	0x80042315: "VSS_E_UNEXPECTED_WRITER_ERROR", 0x80070005: "E_ACCESSDENIED", 0x80070057: "E_INVALIDARG",
	0x8000FFFF: "E_UNEXPECTED", 0x80004005: "E_FAIL", 0x800705B4: "ERROR_TIMEOUT", 0x80010119: "RPC_E_TOO_LATE",
}

const (
	vssObjectNotFound    = 0x80042308
	vssNotSupported      = 0x8004230C
	vssSetInProgress     = 0x80042316
	vssTimeoutHR         = 0x800705B4
	vssErrorNoSuchDevice = 433
	vssErrorNotReady     = 21
	vssErrorDevNotExist  = 55
	vssErrorHandleEOF    = 38
)

// vssHR names an HRESULT, or gives it in hex.
func vssHR(v uint32) string { return cmp.Or(vssHRNames[v], fmt.Sprintf("0x%08X", v)) }

// vssLost: these codes mean the snapshot is gone, and no retry reads it again.
func vssLost(code uint32) bool {
	return code == vssErrorNoSuchDevice || code == vssErrorNotReady || code == vssErrorDevNotExist || code == vssObjectNotFound
}

func vssLostText(name string) string {
	return "The snapshot of " + name + " was lost; the shadow storage is too small. Raise its limit."
}

var vssWriterStates = []string{"UNKNOWN", "STABLE", "WAITING_FOR_FREEZE", "WAITING_FOR_THAW", "WAITING_FOR_POST_SNAPSHOT",
	"WAITING_FOR_BACKUP_COMPLETE", "FAILED_AT_IDENTIFY", "FAILED_AT_PREPARE_BACKUP", "FAILED_AT_PREPARE_SNAPSHOT",
	"FAILED_AT_FREEZE", "FAILED_AT_THAW", "FAILED_AT_POST_SNAPSHOT", "FAILED_AT_BACKUP_COMPLETE", "FAILED_AT_PRE_RESTORE",
	"FAILED_AT_POST_RESTORE", "FAILED_AT_BACKUPSHUTDOWN"}

func vssWriterStateName(state uint32) string {
	if int(state) < len(vssWriterStates) {
		return vssWriterStates[state]
	}
	return fmt.Sprintf("STATE_%d", state)
}

// vssWriterFailures: a failed writer fails the run under "fail" and is a
// warning otherwise.
func vssWriterFailures(writers []vssWriter, policy string) ([]string, error) {
	var warns []string
	for _, w := range writers {
		if !strings.HasPrefix(w.State, "FAILED_AT_") {
			continue
		}
		text := fmt.Sprintf("VSS writer %s failed: %s.", w.Name, w.State)
		if policy == "fail" {
			return nil, errors.New(text)
		}
		warns = append(warns, text)
	}
	return warns, nil
}

// vssMethodChecks are the checks of the VSS method, reported and fixed only
// while it is the primary method; shadow and boot read and fix their state.
func vssMethodChecks(primary ImagingCapability, h vssHost, shadow func() imagingCheck) []imagingCheck {
	if primary.Method != windowsVSSMethod {
		return nil
	}
	list := []imagingCheck{imagingOSFamilyCheck(h.ProductType, h.Build), imagingBitLockerCheck(h)}
	if h.ProductType != 1 {
		list = append(list, imagingBitLockerProviderCheck(h.BitLockerProvider))
	}
	return append(list, shadow())
}

// imagingOSFamilyCheck: builds without a lab proof are reported, not refused.
func imagingOSFamilyCheck(productType byte, build uint32) imagingCheck {
	c := imagingCheck{ID: "win.os_family", State: "ok"}
	if !slices.Contains(vssProvenBuilds[vssProductName(productType)], build) {
		c.State, c.Detail = "manual", fmt.Sprintf("Windows build %d has no recorded lab proof yet; every backup is checked against the snapshot's own file table.", build)
	}
	return c
}

func imagingBitLockerCheck(h vssHost) imagingCheck {
	c := imagingCheck{ID: "win.bitlocker", State: "ok", Blocking: true}
	sys, _ := h.systemDisk()
	for _, v := range h.Volumes {
		if v.BitLocker && sys != nil && len(v.Extents) == 1 && v.Extents[0].Disk == sys.Number {
			c.State, c.Detail, c.Fix = "missing", vssBitLockerText(vssVolumeName(v)), "Fully decrypt the volume, or wait for backup encryption."
			break
		}
	}
	return c
}

// imagingBitLockerProviderCheck applies to Windows Server only.
func imagingBitLockerProviderCheck(present bool) imagingCheck {
	c := imagingCheck{ID: "win.bitlocker_provider", State: "ok"}
	if !present {
		c.State, c.Detail = "manual", "The BitLocker WMI provider is not installed; the volume signature is used instead."
	}
	return c
}

const vssUnbounded = math.MaxUint64

// vssRefVolume is the volume GUID path of a Win32_Volume reference such as
// Win32_Volume.DeviceID="\\\\?\\Volume{...}\\".
func vssRefVolume(ref string) string {
	_, id, ok := strings.Cut(ref, `DeviceID="`)
	if !ok {
		return ""
	}
	return strings.ReplaceAll(strings.TrimSuffix(id, `"`), `\\`, `\`)
}

// vssShadowTarget is the shadow storage a volume of size bytes needs.
func vssShadowTarget(size int64) int64 { return max((size*15+99)/100, 5<<30) }

func vssShadowArgv(volume, diff string, target int64) []string {
	return []string{`C:\Windows\System32\vssadmin.exe`, "resize", "shadowstorage", "/For=" + volume, "/On=" + diff,
		fmt.Sprintf("/MaxSize=%dMB", (target+1<<20-1)>>20)}
}

// vssShadowStorage is one included NTFS volume with its shadow storage row.
type vssShadowStorage struct {
	Volume, Mount string
	Size          int64
	// no row: VSS creates the default at the first snapshot
	Row      bool
	Diff     string
	MaxSpace uint64
}

// imagingShadowStorageCheck raises the first limited shadow storage under
// safe and all; maxSpace reads the limit again after the change.
func imagingShadowStorageCheck(volumes []vssShadowStorage, autoSetup string, run func([]string) error, maxSpace func(string) (uint64, error), now int64) imagingCheck {
	c := imagingCheck{ID: "win.shadow_storage", State: "ok"}
	for _, v := range volumes {
		target := vssShadowTarget(v.Size)
		// a volume below the 5 GiB minimum target, such as the recovery volume, keeps its limit
		if v.Size < 5<<30 || !v.Row || v.MaxSpace == vssUnbounded || v.MaxSpace >= uint64(target) {
			continue
		}
		argv := vssShadowArgv(v.Volume, v.Diff, target)
		name := cmp.Or(v.Mount, v.Volume)
		c.FixArgv, c.Fix = argv, strings.Join(argv, " ")
		if autoSetup != "safe" && autoSetup != "all" {
			c.State, c.Detail = "missing", fmt.Sprintf("Shadow storage of %s is limited to %d MB.", name, v.MaxSpace>>20)
			return c
		}
		err := run(argv)
		if err == nil {
			var after uint64
			if after, err = maxSpace(v.Volume); err == nil && after != vssUnbounded && after < uint64(target) {
				err = fmt.Errorf("the limit is still %d MB", after>>20)
			}
		}
		if err != nil {
			c.State, c.Detail = "failed", fmt.Sprintf("Raising the shadow storage of %s failed: %v.", name, err)
			return c
		}
		c.State, c.Detail, c.FixedAt = "fixed", fmt.Sprintf("Shadow storage of %s was limited to %d MB and is raised.", name, v.MaxSpace>>20), &now
		return c
	}
	return c
}
