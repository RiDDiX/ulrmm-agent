// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build windows

package agent

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procGetFirmwareType = modkernel32.NewProc("GetFirmwareType")
	procIsProcessInJob  = modkernel32.NewProc("IsProcessInJob")
)

const vssSnapshotWait = 2 * time.Hour

// vssInventory reads the facts of the backup source from the Windows APIs;
// it starts no VSS call.
func vssInventory() vssHost {
	v := windows.RtlGetVersion()
	h := vssHost{Arch: runtime.GOARCH, Build: v.BuildNumber, ProductType: v.ProductType, Requester: vssConstructor() != nil}
	var firmware uint32
	if r, _, _ := procGetFirmwareType.Call(uintptr(unsafe.Pointer(&firmware))); r != 0 {
		h.UEFI = firmware == 2
	}
	if rows, err := wmiNS[struct{ UUID string }]("SELECT UUID FROM Win32_ComputerSystemProduct", `root\CIMV2`); err == nil && len(rows) > 0 {
		h.DeviceUUID = rows[0].UUID
	}
	h.SystemVolume = vssVolumeOf(cmp.Or(os.Getenv("SystemRoot"), `C:\Windows`))
	h.Volumes = vssVolumes()
	numbers := map[uint32]bool{}
	for _, vol := range h.Volumes {
		for _, e := range vol.Extents {
			numbers[e.Disk] = true
		}
	}
	for n := range numbers {
		if d, err := vssReadDisk(n); err == nil {
			h.Disks = append(h.Disks, d)
		}
	}
	slices.SortFunc(h.Disks, func(a, b vssDisk) int { return cmp.Compare(a.Number, b.Number) })
	if sys, _ := h.systemDisk(); sys != nil && sys.Style == "gpt" {
		if head, err := vssReadHead(sys.Number, sys.SectorSize); err == nil {
			if g, err := vssParseGPT(head, sys.SectorSize); err == nil {
				sys.Entries, sys.EntrySize = g.Entries, g.EntrySize
			}
		}
	}
	h.BitLockerProvider = vssBitLocker(&h)
	return h
}

// vssVolumeOf is the volume GUID path that holds path.
func vssVolumeOf(path string) string {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return ""
	}
	root := make([]uint16, windows.MAX_PATH)
	if windows.GetVolumePathName(p, &root[0], uint32(len(root))) != nil {
		return ""
	}
	name := make([]uint16, 64)
	if windows.GetVolumeNameForVolumeMountPoint(&root[0], &name[0], uint32(len(name))) != nil {
		return ""
	}
	return windows.UTF16ToString(name)
}

func vssVolumes() []vssVolume {
	var out []vssVolume
	buf := make([]uint16, windows.MAX_PATH)
	find, err := windows.FindFirstVolume(&buf[0], uint32(len(buf)))
	if err != nil {
		return nil
	}
	defer windows.FindVolumeClose(find)
	for {
		out = append(out, vssDescribe(windows.UTF16ToString(buf)))
		if windows.FindNextVolume(find, &buf[0], uint32(len(buf))) != nil {
			return out
		}
	}
}

func vssDescribe(id string) vssVolume {
	v := vssVolume{ID: id}
	p, err := windows.UTF16PtrFromString(id)
	if err != nil {
		return v
	}
	names := make([]uint16, 1024)
	var size uint32
	if windows.GetVolumePathNamesForVolumeName(p, &names[0], uint32(len(names)), &size) == nil {
		v.Mount = vssFirstDrive(names[:min(int(size), len(names))])
	}
	v.Fixed = windows.GetDriveType(p) == windows.DRIVE_FIXED
	fs := make([]uint16, 64)
	if windows.GetVolumeInformation(p, nil, 0, nil, nil, nil, &fs[0], uint32(len(fs))) == nil {
		v.FS = windows.UTF16ToString(fs)
	}
	var free, total, totalFree uint64
	if windows.GetDiskFreeSpaceEx(p, &free, &total, &totalFree) == nil && total >= totalFree {
		v.Used = int64(total - totalFree)
	}
	dev, err := windows.UTF16PtrFromString(strings.TrimSuffix(id, `\`))
	if err != nil {
		return v
	}
	h, err := windows.CreateFile(dev, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return v
	}
	defer windows.CloseHandle(h)
	if b, err := vssIoctl(h, ioctlVolumeGetDiskExtents, nil, 8+24*16); err == nil {
		v.Extents = vssParseExtents(b)
	}
	return v
}

func vssDrive(n uint32) string { return fmt.Sprintf(`\\.\PhysicalDrive%d`, n) }

// vssReadDisk reads the geometry and partition layout of one disk.
func vssReadDisk(n uint32) (vssDisk, error) {
	d := vssDisk{Number: n}
	h, err := vssOpen(vssDrive(n))
	if err != nil {
		return d, err
	}
	defer windows.CloseHandle(h)
	g, err := vssIoctl(h, ioctlDiskGetDriveGeometryEx, nil, 256)
	if err != nil {
		return d, fmt.Errorf("geometry of disk %d: %v", n, err)
	}
	b, err := vssIoctl(h, ioctlDiskGetDriveLayoutEx, nil, 48+144*256)
	if err != nil {
		return d, fmt.Errorf("layout of disk %d: %v", n, err)
	}
	return vssParseDisk(n, g, b)
}

// vssReadAll reads [off, off+n) of a disk into a Go slice.
func vssReadAll(disk *vssDevice, off, n int64) ([]byte, error) {
	buf, free, err := vssAlloc(n)
	if err != nil {
		return nil, err
	}
	defer free()
	if _, err := disk.ReadAt(buf, off); err != nil {
		return nil, err
	}
	return bytes.Clone(buf), nil
}

// vssReadHead is the first MiB of a disk.
func vssReadHead(n uint32, sector int64) ([]byte, error) {
	h, err := vssOpen(vssDrive(n))
	if err != nil {
		return nil, err
	}
	disk := &vssDevice{h: h, length: vssHeadSize, sector: sector, name: vssDrive(n)}
	defer disk.Close()
	return vssReadAll(disk, 0, vssHeadSize)
}

// vssBitLocker marks every volume that BitLocker has not fully decrypted
// and tells whether the WMI provider answered; without it the volume
// signature at byte 3 of its first sector decides.
func vssBitLocker(h *vssHost) bool {
	rows, err := wmiNS[struct {
		DeviceID         string
		ConversionStatus uint32
	}]("SELECT DeviceID, ConversionStatus FROM Win32_EncryptableVolume", `root\CIMV2\Security\MicrosoftVolumeEncryption`)
	if err == nil {
		for _, r := range rows {
			for i := range h.Volumes {
				if strings.EqualFold(h.Volumes[i].ID, r.DeviceID) && r.ConversionStatus != 0 {
					h.Volumes[i].BitLocker = true
				}
			}
		}
		return true
	}
	for i := range h.Volumes {
		v := &h.Volumes[i]
		d := (*vssDisk)(nil)
		if len(v.Extents) == 1 {
			d = h.disk(v.Extents[0].Disk)
		}
		if d == nil || d.SectorSize <= 0 {
			continue
		}
		dh, err := vssOpen(vssDrive(d.Number))
		if err != nil {
			continue
		}
		disk := &vssDevice{h: dh, length: d.Size, sector: d.SectorSize, name: vssDrive(d.Number)}
		if first, err := vssReadAll(disk, v.Extents[0].Offset, d.SectorSize); err == nil && string(first[3:11]) == "-FVE-FS-" {
			v.BitLocker = true
		}
		disk.Close()
	}
	return false
}

// vssStream passes the child's stdout through. Its end is io.EOF only when
// the child exited 0 after its trailer event.
type vssStream struct {
	cmd        *exec.Cmd
	run        *imagingRun
	in, out    *os.File
	events     *os.File
	job        windows.Handle
	stderr     imagingTail
	exited     chan struct{}
	waitErr    error
	snapshot   chan struct{}
	eventsDone chan struct{}

	mu      sync.Mutex
	trailer *vssEvent
	bad     error
	// ends the watch on the run's context
	unwatch func() bool

	seal   map[string]any
	err    error
	closed sync.Once
}

// startWindowsVSS starts the child in a kill-on-close job, gives it the job
// on stdin and returns once its snapshot set exists.
func startWindowsVSS(ctx context.Context, expected ImagingCapability, job vssJob) (io.ReadCloser, error) {
	if !vssDeviceUUID.MatchString(expected.JobID) {
		return nil, errors.New("Windows backup requires a valid capture request ID")
	}
	if expected.run == nil {
		return nil, errors.New("This backup method needs the current server.")
	}
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	var files []*os.File
	pipe := func() (*os.File, *os.File) {
		r, w, e := os.Pipe()
		if e != nil {
			err = cmp.Or(err, e)
			return nil, nil
		}
		files = append(files, r, w)
		return r, w
	}
	inR, inW := pipe()
	outR, outW := pipe()
	evR, evW := pipe()
	closeAll := func() {
		for _, f := range files {
			f.Close()
		}
	}
	if err == nil {
		err = windows.SetHandleInformation(windows.Handle(evW.Fd()), windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT)
	}
	if err != nil {
		closeAll()
		return nil, err
	}
	jobHandle, err := newTermJob()
	if err != nil {
		closeAll()
		return nil, err
	}
	s := &vssStream{run: expected.run, in: inW, out: outR, events: evR, job: jobHandle,
		exited: make(chan struct{}), snapshot: make(chan struct{}), eventsDone: make(chan struct{})}
	s.cmd = exec.Command(self, "imaging-stream", "--point", expected.JobID)
	s.cmd.Stdin, s.cmd.Stdout, s.cmd.Stderr = inR, outW, &s.stderr
	s.cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, AdditionalInheritedHandles: []syscall.Handle{syscall.Handle(evW.Fd())}}
	job.EventsHandle = uint64(evW.Fd())
	err = s.cmd.Start()
	inR.Close()
	outW.Close()
	evW.Close()
	if err != nil {
		inW.Close()
		outR.Close()
		evR.Close()
		windows.CloseHandle(jobHandle)
		return nil, err
	}
	go func() {
		s.waitErr = s.cmd.Wait()
		close(s.exited)
	}()
	go s.readEvents()
	// the job binds the child before it reads its job and starts any VSS call
	process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(s.cmd.Process.Pid))
	if err == nil {
		err = windows.AssignProcessToJobObject(jobHandle, process)
		windows.CloseHandle(process)
	}
	if err == nil {
		var line []byte
		if line, err = json.Marshal(job); err == nil {
			_, err = inW.Write(append(line, '\n'))
		}
	}
	if err != nil {
		s.Close()
		return nil, err
	}
	select {
	case <-s.snapshot:
		// Read waits on the child; a stop of the run must still reach it
		s.mu.Lock()
		s.unwatch = context.AfterFunc(ctx, func() { s.Close() })
		s.mu.Unlock()
		return s, nil
	case <-s.exited:
		s.Close()
		return nil, &imagingStreamError{cmp.Or(s.stderr.last(), "the backup child ended before its snapshot")}
	case <-ctx.Done():
		s.Close()
		return nil, context.Cause(ctx)
	case <-time.After(vssSnapshotWait):
		s.Close()
		return nil, &imagingStreamError{"The VSS snapshot was not ready within 2 hours."}
	}
}

// readEvents forwards the child's events to the run until the pipe ends.
func (s *vssStream) readEvents() {
	defer close(s.eventsDone)
	lines := bufio.NewScanner(s.events)
	lines.Buffer(make([]byte, 0, 4096), vssEventMax)
	snapshot := false
	for lines.Scan() {
		e, err := parseVSSEvent(lines.Bytes())
		if err != nil {
			s.mu.Lock()
			s.bad = cmp.Or(s.bad, err)
			s.mu.Unlock()
			continue
		}
		switch e.E {
		case "log":
			s.run.logf("%s", e.Line)
		case "warn":
			s.run.warn(e.Code, e.Detail)
		case "step":
			s.run.setStep(e.Step)
			if e.ExpectedBytes != nil {
				s.run.expect(*e.ExpectedBytes)
			}
		case "snapshot":
			if s.run != nil {
				s.run.mu.Lock()
				s.run.metrics = captureMetrics{Engine: "vss", Mode: "bitmap_hash", Consistency: "vss"}
				for _, w := range e.Writers {
					s.run.metrics.Writers = append(s.run.metrics.Writers, writerResult{w.Name, w.State, w.Failure, true})
					if w.Failure != "" || strings.HasPrefix(w.State, "FAILED_") {
						s.run.metrics.Consistency = "degraded"
					}
				}
				s.run.mu.Unlock()
			}
			s.run.logf("Snapshot set %s holds the volumes; %d VSS writers reported.", e.Set, len(e.Writers))
			if !snapshot {
				snapshot = true
				close(s.snapshot)
			}
		case "trailer":
			s.mu.Lock()
			s.trailer = &e
			s.mu.Unlock()
		}
	}
	if err := lines.Err(); err != nil {
		s.mu.Lock()
		s.bad = cmp.Or(s.bad, err)
		s.mu.Unlock()
	}
}

func (s *vssStream) Read(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	n, err := s.out.Read(p)
	if err == io.EOF {
		s.err = s.finish()
	} else if err != nil {
		s.err = &imagingStreamError{err.Error()}
	}
	return n, s.err
}

func (s *vssStream) finish() error {
	select {
	case <-s.exited:
	case <-time.After(vssExitWait):
		s.cmd.Process.Kill()
		<-s.exited
	}
	// the trailer is in the pipe already; a handle that leaked into another
	// process must not hold the end of the events
	select {
	case <-s.eventsDone:
	case <-time.After(vssStopWait):
		s.events.Close()
		<-s.eventsDone
	}
	s.mu.Lock()
	trailer, bad := s.trailer, s.bad
	s.mu.Unlock()
	seal, err := vssStreamEnd(s.waitErr, trailer, bad, s.stderr.last())
	s.seal = seal
	return err
}

func (s *vssStream) SealFields() map[string]any { return s.seal }

// Steps: the child reports scan and transfer itself.
func (s *vssStream) Steps() bool { return true }

// Close stops a child that still runs: stdin closes, so it aborts the
// backup and releases the snapshot; after the stop wait it is terminated.
// After its trailer the child ends BackupComplete first.
func (s *vssStream) Close() error {
	s.closed.Do(func() {
		s.mu.Lock()
		if s.unwatch != nil {
			s.unwatch()
		}
		s.mu.Unlock()
		s.in.Close()
		s.out.Close()
		select {
		case <-s.exited:
		case <-time.After(vssStopWait):
			// the trailer is read by now when the child sent it
			s.mu.Lock()
			trailer := s.trailer != nil
			s.mu.Unlock()
			select {
			case <-s.exited:
			case <-time.After(vssChildStopWait(trailer) - vssStopWait):
				s.cmd.Process.Kill()
				<-s.exited
			}
		}
		s.events.Close()
		<-s.eventsDone
		windows.CloseHandle(s.job)
	})
	return nil
}

// vssChild is the state of the imaging-stream child.
type vssChild struct {
	job     vssJob
	events  *os.File
	mu      sync.Mutex
	stop    chan struct{}
	report  vssReport
	cleanup []func()
}

func (c *vssChild) send(e vssEvent) {
	line, _ := json.Marshal(e)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events.Write(append(line, '\n'))
}

func (c *vssChild) stopped() bool {
	select {
	case <-c.stop:
		return true
	default:
		return false
	}
}

func (c *vssChild) logf(format string, v ...any) {
	c.send(vssEvent{E: "log", Line: clip(fmt.Sprintf(format, v...), imagingTextMax)})
}

func (c *vssChild) warn(detail string) {
	detail = clip(detail, imagingTextMax)
	c.report.Warnings = append(c.report.Warnings, detail)
	c.send(vssEvent{E: "warn", Code: "vss", Detail: detail})
}

// ImagingStreamCommand is the VSS backup child. It reads its job from
// stdin, checks that it runs inside its job object, takes the snapshot and
// writes the stream to stdout. A closed stdin stops it with exit code 3.
func ImagingStreamCommand(args []string) error {
	f := flag.NewFlagSet("imaging-stream", flag.ContinueOnError)
	point := f.String("point", "", "Approved image UUID")
	if err := f.Parse(args); err != nil {
		return err
	}
	in := bufio.NewReaderSize(os.Stdin, 64<<10)
	var line []byte
	for {
		chunk, err := in.ReadSlice('\n')
		line = append(line, chunk...)
		if err == bufio.ErrBufferFull && len(line) <= vssJobMax {
			continue
		}
		if err != nil || len(line) > vssJobMax {
			line = nil
		}
		break
	}
	job, err := parseVSSJob(line, *point)
	if err != nil {
		return err
	}
	var inJob int32
	if r, _, _ := procIsProcessInJob.Call(uintptr(windows.CurrentProcess()), 0, uintptr(unsafe.Pointer(&inJob))); r == 0 || inJob == 0 {
		return errors.New("The backup child is not inside its job object.")
	}
	if job.Priority == "background" {
		windows.SetPriorityClass(windows.CurrentProcess(), windows.PROCESS_MODE_BACKGROUND_BEGIN)
	}
	// COM and every VSS call stay on this thread
	runtime.LockOSThread()
	c := &vssChild{job: job, events: os.NewFile(uintptr(job.EventsHandle), "events"), stop: make(chan struct{})}
	go func() {
		io.Copy(io.Discard, in)
		close(c.stop)
	}()
	err = c.run()
	c.closeAll()
	if errors.Is(err, errVSSStopped) || err != nil && c.stopped() {
		os.Exit(3)
	}
	if err != nil {
		return errors.New(strings.ToValidUTF8(clip(strings.ReplaceAll(err.Error(), "\n", " "), 220), ""))
	}
	return nil
}

// closeAll releases the handles and buffers of the run, last opened first.
func (c *vssChild) closeAll() {
	for i := len(c.cleanup) - 1; i >= 0; i-- {
		c.cleanup[i]()
	}
	c.cleanup = nil
}

func (c *vssChild) run() error {
	c.report = vssReport{Format: 1, Writers: []vssWriter{}, Volumes: []*vssVolumeStats{}, Retries: []vssRetry{}, Warnings: []string{}}
	c.send(vssEvent{E: "step", Step: "snapshot"})
	uninit, err := vssCOMInit()
	if err != nil {
		return err
	}
	defer uninit()
	// the paging file opens on the snapshot need them
	enablePrivilege("SeBackupPrivilege")
	enablePrivilege("SeManageVolumePrivilege")
	h := vssInventory()
	included, err := vssPreflight(c.job.Approved, vssCapability(h))
	if err != nil {
		return err
	}
	var ids []string
	for _, v := range included {
		ids = append(ids, v.ID)
	}
	disks, err := c.captureDisks(h, included)
	if err != nil {
		return err
	}
	if err := vssPlan(h, disks, ids, func(string) bool { return true }); err != nil {
		return err
	}
	start := time.Now()
	r, err := newVSSRequester(c.stop, c.logf)
	if err != nil {
		return err
	}
	complete := false
	// no handle on a shadow device stays open while the set is released
	defer func() {
		c.closeAll()
		r.finish(complete)
	}()
	if err := r.async(vGatherWriterMetadata, "GatherWriterMetadata"); err != nil {
		return err
	}
	c.report.Timings.Metadata = time.Since(start).Milliseconds()
	start = time.Now()
	if err := r.start(); err != nil {
		return err
	}
	joined := map[string]windows.GUID{}
	for _, v := range included {
		snapshot, supported, hr := r.add(v.ID)
		in, err := vssJoin(v, supported, hr)
		switch {
		case err != nil:
			return err
		case in:
			joined[v.ID] = snapshot
		default:
			c.logf("Volume %s is not in the snapshot set (%s) and is read from the disk twice.", cmp.Or(v.Mount, v.ID), vssHR(hr))
		}
	}
	if err := vssPlan(h, disks, ids, func(id string) bool { _, ok := joined[id]; return ok }); err != nil {
		return err
	}
	if err := r.async(vPrepareForBackup, "PrepareForBackup"); err != nil {
		return err
	}
	if err := r.async(vDoSnapshotSet, "DoSnapshotSet"); err != nil {
		return err
	}
	if c.report.Writers, err = r.writers(); err != nil {
		return err
	}
	warns, err := vssWriterFailures(c.report.Writers, c.job.WriterFailure)
	if err != nil {
		return err
	}
	for _, w := range warns {
		c.warn(w)
	}
	devices := map[string]string{}
	for id, snapshot := range joined {
		device, hr := r.device(snapshot)
		if hr != 0 {
			if vssLost(hr) {
				return errors.New(vssLostText(id))
			}
			return vssFailed("GetSnapshotProperties", hr)
		}
		devices[id] = device
	}
	c.report.Timings.Snapshot = time.Since(start).Milliseconds()
	c.send(vssEvent{E: "snapshot", Set: r.set.String(), Writers: c.report.Writers})

	start = time.Now()
	c.send(vssEvent{E: "step", Step: "scan"})
	buf, free, err := vssAlloc(imagingBlock)
	if err != nil {
		return err
	}
	c.cleanup = append(c.cleanup, free)
	stream, volumes, expected, err := c.members(disks, devices, buf)
	if err != nil {
		return err
	}
	check, checks, err := vssFileChecks(volumes, c.job.FileCheckSeed, c.job.FileCheckCount, func() error {
		if c.stopped() {
			return errVSSStopped
		}
		return nil
	})
	if err != nil {
		return err
	}
	c.report.Checks = checks
	c.logf("The file tables hold %d records in use with %d runs, all in used clusters; %d of %d eligible files are checked, %d skipped.",
		checks.MFT.Records, checks.MFT.Runs, checks.FileCheck.Chosen, checks.FileCheck.Eligible, checks.FileCheck.Skipped)
	layout, err := vssLayoutJSON(h, disks)
	if err != nil {
		return err
	}
	expected += int64(len(layout))
	c.report.Timings.Scan = time.Since(start).Milliseconds()
	c.send(vssEvent{E: "step", Step: "transfer", ExpectedBytes: &expected})
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	go func() {
		select {
		case <-c.stop:
			cancel(errVSSStopped)
		case <-ctx.Done():
		}
	}()
	out := bufio.NewWriterSize(os.Stdout, 1<<20)
	trailer, err := vssWriteStream(ctx, out, layout, stream, check, &c.report, buf)
	if err == nil {
		err = out.Flush()
	}
	if err != nil {
		return err
	}
	c.send(vssEvent{E: "trailer", Layout: &trailer.Layout, FileCheck: &trailer.FileCheck, Report: &trailer.Report})
	complete = true
	// the agent's end of stream comes now, not after BackupComplete; nothing
	// writes to stdout after this, so its close cannot fail the stream
	os.Stdout.Close()
	return nil
}

// captureDisks reads the head and the backup GPT of the system disk and of
// every disk with an included volume, the system disk first.
func (c *vssChild) captureDisks(h vssHost, included []ImagingVolume) ([]vssPlanDisk, error) {
	sys, _ := h.systemDisk()
	if sys == nil {
		return nil, errors.New("The backup source changed.")
	}
	keys := []string{sys.ID}
	for _, v := range included {
		if !slices.Contains(keys, v.Disk) {
			keys = append(keys, v.Disk)
		}
	}
	slices.Sort(keys[1:])
	var disks []vssPlanDisk
	for _, key := range keys {
		i := slices.IndexFunc(h.Disks, func(d vssDisk) bool { return d.ID == key })
		if i < 0 {
			return nil, errors.New("The backup source changed.")
		}
		d := h.Disks[i]
		head, err := vssReadHead(d.Number, d.SectorSize)
		if err != nil {
			return nil, fmt.Errorf("Reading the start of disk %s failed: %v", d.ID, err)
		}
		g, err := vssParseGPT(head, d.SectorSize)
		if err != nil {
			return nil, fmt.Errorf("Disk %s: %v", d.ID, err)
		}
		dh, err := vssOpen(vssDrive(d.Number))
		if err != nil {
			return nil, fmt.Errorf("Opening disk %s failed: %v.", d.ID, err)
		}
		disk := &vssDevice{h: dh, length: d.Size, sector: d.SectorSize, name: "disk " + d.ID}
		n := g.backupSectors(d.SectorSize) * d.SectorSize
		backup, err := vssReadAll(disk, d.Size-n, n)
		disk.Close()
		if err != nil {
			return nil, err
		}
		disks = append(disks, vssPlanDisk{Disk: d, System: d.Number == sys.Number, GPT: g, Head: head, Backup: backup})
	}
	return disks, nil
}

// members opens the source of every partition member: the shadow device,
// with the NTFS bitmap and the paging files cleared, or the disk. The NTFS
// shadow members also get a second handle for their file checks.
func (c *vssChild) members(disks []vssPlanDisk, devices map[string]string, buf []byte) ([]vssStreamDisk, []vssNTFSVolume, int64, error) {
	var out []vssStreamDisk
	var volumes []vssNTFSVolume
	var expected int64
	for _, d := range disks {
		sd := vssStreamDisk{key: d.Disk.ID, head: d.Head, backup: d.Backup}
		expected += int64(len(d.Head) + len(d.Backup))
		for _, p := range d.Parts {
			l := p.Layout
			if l.Member == nil {
				continue
			}
			name := cmp.Or(l.Mount, l.Volume, *l.Member)
			stats := &vssVolumeStats{Member: *l.Member, Mount: l.Mount, Read: l.Read, Paging: []vssPaging{}}
			c.report.Volumes = append(c.report.Volumes, stats)
			m := &vssMember{name: *l.Member, length: l.Length, stats: stats}
			raw := func(name string) (*vssDevice, error) {
				h, err := vssOpen(vssDrive(d.Disk.Number))
				if err != nil {
					return nil, fmt.Errorf("Opening disk %s failed: %v.", d.Disk.ID, err)
				}
				return &vssDevice{h: h, base: l.Offset, length: l.Length, sector: d.Disk.SectorSize, name: name}, nil
			}
			switch l.Read {
			case "shadow":
				dev, err := vssOpenShadow(devices[l.Volume], name, l.Length, d.Disk.SectorSize)
				if err != nil {
					return nil, nil, 0, err
				}
				c.cleanup = append(c.cleanup, dev.Close)
				if l.FS == "NTFS" {
					var bitmap []byte
					if m.mask, bitmap, err = vssMaskOf(dev, devices[l.Volume], c.job.ExcludePagingFiles, stats, c.logf); err != nil {
						return nil, nil, 0, err
					}
					walk, err := vssOpenWalk(devices[l.Volume], name, l.Length, d.Disk.SectorSize)
					if err != nil {
						return nil, nil, 0, err
					}
					c.cleanup = append(c.cleanup, walk.Close)
					volumes = append(volumes, vssNTFSVolume{Member: *l.Member, Name: name, Dev: walk, Length: l.Length, Cluster: m.mask.cluster,
						Bitmap: bitmap, Clusters: m.mask.covered / m.mask.cluster, Open: vssSnapshotFile(devices[l.Volume])})
				}
				m.open = func() (io.ReaderAt, func(), error) { return dev, func() {}, nil }
			case "raw-double":
				label := fmt.Sprintf("Partition %d on disk %s", l.Number, d.Disk.ID)
				m.open = func() (io.ReaderAt, func(), error) {
					disk, err := raw(label)
					if err != nil {
						return nil, nil, err
					}
					defer disk.Close()
					data, attempts, free, err := vssRawDouble(disk, l.Length, label, buf, vssAlloc)
					c.report.Retries = append(c.report.Retries, vssRetry{*l.Member, attempts})
					if err != nil {
						return nil, nil, err
					}
					return bytes.NewReader(data), free, nil
				}
			default:
				m.open = func() (io.ReaderAt, func(), error) {
					disk, err := raw(name)
					if err != nil {
						return nil, nil, err
					}
					return disk, disk.Close, nil
				}
			}
			sd.parts = append(sd.parts, m)
			expected += l.Length
		}
		out = append(out, sd)
	}
	return out, volumes, expected, nil
}

func init() {
	setPriority := modkernel32.NewProc("SetThreadPriority")
	imagingBackgroundIO = func() (func(), error) {
		runtime.LockOSThread()
		thread := uintptr(windows.CurrentThread())
		const begin, end = 0x10000, 0x20000 // THREAD_MODE_BACKGROUND_BEGIN and END
		if ok, _, err := setPriority.Call(thread, begin); ok == 0 {
			runtime.UnlockOSThread()
			return nil, err
		}
		return func() { setPriority.Call(thread, end); runtime.UnlockOSThread() }, nil
	}
}
