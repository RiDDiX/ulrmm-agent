// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build windows

package agent

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// IVssBackupComponents through raw vtable calls, in the method order of
// vsbackup.h.

var (
	modVSSAPI                = windows.NewLazySystemDLL("vssapi.dll")
	procCoInitializeSecurity = windows.NewLazySystemDLL("ole32.dll").NewProc("CoInitializeSecurity")
	procSysFreeString        = windows.NewLazySystemDLL("oleaut32.dll").NewProc("SysFreeString")
)

var vssConstructors = []string{
	"CreateVssBackupComponentsInternal",
	"?CreateVssBackupComponents@@YAJPEAPEAVIVssBackupComponents@@@Z", // x64 and ARM64 mangling
	"?CreateVssBackupComponents@@YGJPAPAVIVssBackupComponents@@@Z",   // x86 __stdcall mangling
}

var vssFreeProperties = []string{"VssFreeSnapshotPropertiesInternal", "VssFreeSnapshotProperties"}

// IVssBackupComponents vtable slots, IUnknown 0 to 2 first, and IVssAsync's.
const (
	vRelease               = 2
	vInitializeForBackup   = 5
	vSetBackupState        = 6
	vGatherWriterMetadata  = 9
	vPrepareForBackup      = 14
	vAbortBackup           = 15
	vGatherWriterStatus    = 16
	vGetWriterStatusCount  = 17
	vFreeWriterStatus      = 18
	vGetWriterStatus       = 19
	vBackupComplete        = 27
	vSetContext            = 35
	vStartSnapshotSet      = 36
	vAddToSnapshotSet      = 37
	vDoSnapshotSet         = 38
	vGetSnapshotProperties = 42
	vIsVolumeSupported     = 44
	aCancel                = 3
	aWait                  = 4
	aQueryStatus           = 5
)

const (
	vssCtxBackup      = 0
	vssBtCopy         = 5
	vssSAsyncPending  = 0x00042309
	vssSAsyncFinished = 0x0004230A
	vssRPCTooLate     = 0x80010119
	vssStartDeadline  = 8 * time.Minute
	vssStartRetry     = 5 * time.Second
)

// errVSSStopped: the agent closed the child's stdin.
var errVSSStopped = errors.New("The backup was stopped.")

// vssConstructor is the first constructor export of vssapi.dll, or nil.
func vssConstructor() *windows.LazyProc {
	for _, n := range vssConstructors {
		if p := modVSSAPI.NewProc(n); p.Find() == nil {
			return p
		}
	}
	return nil
}

type vssCOM struct{ p unsafe.Pointer }

func (o vssCOM) call(slot int, args ...uintptr) uint32 {
	vtbl := *(*unsafe.Pointer)(o.p)
	fn := *(*uintptr)(unsafe.Add(vtbl, uintptr(slot)*unsafe.Sizeof(uintptr(0))))
	r, _, _ := syscall.SyscallN(fn, append([]uintptr{uintptr(o.p)}, args...)...)
	return uint32(r)
}

type vssSnapshotProp struct {
	SnapshotID, SnapshotSetID windows.GUID
	SnapshotsCount            int32
	DeviceObject              *uint16
	OriginalVolume            *uint16
	OriginatingMachine        *uint16
	ServiceMachine            *uint16
	ExposedName               *uint16
	ExposedPath               *uint16
	ProviderID                windows.GUID
	Attributes                int32
	CreationTimestamp         int64
	Status                    int32
	_                         [8]byte // room for MSVC tail padding
}

// vssOut holds the out-parameters and GUIDs passed by address: call is no
// system call, so the compiler would neither keep a local in place nor alive.
type vssOut struct {
	async             unsafe.Pointer
	status, supported int32
	null, id          windows.GUID
	count             uint32
	instance, writer  windows.GUID
	name              *uint16
	state, failure    uint32
	prop              vssSnapshotProp
}

// vssRequester is one IVssBackupComponents. Every call runs on the OS
// thread the caller locked.
type vssRequester struct {
	bc      vssCOM
	free    *windows.LazyProc
	stop    <-chan struct{}
	logf    func(string, ...any)
	set     windows.GUID
	started bool
	out     vssOut
}

func vssFailed(step string, v uint32) error {
	if v == 0 {
		return nil
	}
	return fmt.Errorf("%s failed: %s.", step, vssHR(v))
}

func (r *vssRequester) stopped() bool {
	select {
	case <-r.stop:
		return true
	default:
		return false
	}
}

// vssCOMInit initializes COM on this thread and the process security the
// writers' calls back need. It comes before any other COM use, WMI included,
// which would set a default security; its function ends COM after Release.
func vssCOMInit() (func(), error) {
	if err := windows.CoInitializeEx(0, windows.COINIT_MULTITHREADED); err != nil && err != syscall.Errno(1) {
		return nil, fmt.Errorf("CoInitializeEx failed: %v.", err)
	}
	// pSecDesc, cAuthSvc -1, asAuthSvc, pReserved1, PKT_PRIVACY, IMPERSONATE, pAuthList, EOAC_STATIC_CLOAKING, pReserved3
	if v, _, _ := procCoInitializeSecurity.Call(0, ^uintptr(0), 0, 0, 6, 3, 0, 0x20, 0); uint32(v) != 0 && uint32(v) != vssRPCTooLate {
		windows.CoUninitialize()
		return nil, vssFailed("CoInitializeSecurity", uint32(v))
	}
	return windows.CoUninitialize, nil
}

// newVSSRequester creates the object in the backup context for a copy
// backup, on the thread vssCOMInit ran on.
func newVSSRequester(stop <-chan struct{}, logf func(string, ...any)) (*vssRequester, error) {
	return requestVSS(stop, logf, false)
}
func requestVSS(stop <-chan struct{}, logf func(string, ...any), components bool) (*vssRequester, error) {
	ctor := vssConstructor()
	if ctor == nil {
		return nil, errors.New("The VSS requester interface is unavailable.")
	}
	r := &vssRequester{stop: stop, logf: logf}
	for _, n := range vssFreeProperties {
		if p := modVSSAPI.NewProc(n); p.Find() == nil {
			r.free = p
			break
		}
	}
	v, _, _ := ctor.Call(uintptr(unsafe.Pointer(&r.bc.p)))
	if uint32(v) != 0 || r.bc.p == nil {
		return nil, vssFailed("CreateVssBackupComponents", uint32(v))
	}
	if err := vssFailed("InitializeForBackup", r.bc.call(vInitializeForBackup, 0)); err != nil {
		r.release()
		return nil, err
	}
	if err := vssFailed("SetContext", r.bc.call(vSetContext, vssCtxBackup)); err != nil {
		r.release()
		return nil, err
	}
	selectComponents, backupType := uintptr(0), uintptr(vssBtCopy)
	if components {
		selectComponents, backupType = 1, 1
	} // VSS_BT_FULL
	if err := vssFailed("SetBackupState", r.bc.call(vSetBackupState, selectComponents, 0, backupType, 0)); err != nil {
		r.release()
		return nil, err
	}
	return r, nil
}

// wait waits on an IVssAsync and releases it.
func (r *vssRequester) wait(a vssCOM, step string) error {
	defer a.call(vRelease)
	limit, stops := vssAsyncPlan(step)
	end := time.Now().Add(limit)
	for {
		a.call(aWait, 250)
		if v := a.call(aQueryStatus, uintptr(unsafe.Pointer(&r.out.status)), 0); v != 0 {
			return vssFailed(step, v)
		}
		switch st := r.out.status; uint32(st) {
		case vssSAsyncFinished, 0:
			return nil
		case vssSAsyncPending:
			if stops && r.stopped() {
				a.call(aCancel)
				return errVSSStopped
			}
			if time.Now().After(end) {
				a.call(aCancel)
				return vssFailed(step, vssTimeoutHR)
			}
		default:
			return vssFailed(step, uint32(st))
		}
	}
}

// async runs one method that answers with an IVssAsync.
func (r *vssRequester) async(slot int, step string) error {
	if _, stops := vssAsyncPlan(step); stops && r.stopped() {
		return errVSSStopped
	}
	start := time.Now()
	if v := r.bc.call(slot, uintptr(unsafe.Pointer(&r.out.async))); v != 0 {
		return vssFailed(step, v)
	}
	a := vssCOM{r.out.async}
	r.out.async = nil
	err := r.wait(a, step)
	r.logf("%s took %.1f s.", step, time.Since(start).Seconds())
	return err
}

// start opens the snapshot set; an unfinished set of a requester that died
// lingers for minutes, so its error is retried.
func (r *vssRequester) start() error {
	end := time.Now().Add(vssStartDeadline)
	for {
		v := r.bc.call(vStartSnapshotSet, uintptr(unsafe.Pointer(&r.set)))
		if v != vssSetInProgress || time.Now().After(end) {
			r.started = v == 0
			return vssFailed("StartSnapshotSet", v)
		}
		select {
		case <-r.stop:
			return errVSSStopped
		case <-time.After(vssStartRetry):
		}
	}
}

// add puts a volume into the set; supported is false when the provider
// does not take it, and hr is the error of the join.
func (r *vssRequester) add(volume string) (snapshot windows.GUID, supported bool, hr uint32) {
	name, err := windows.UTF16PtrFromString(volume)
	if err != nil {
		return snapshot, false, 0x80070057
	}
	hr = r.bc.call(vIsVolumeSupported, append(vssGUIDArgs(&r.out.null), uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&r.out.supported)))...)
	runtime.KeepAlive(name)
	if hr == 0 && r.out.supported == 0 {
		hr = vssNotSupported
	}
	if hr != 0 {
		return snapshot, false, hr
	}
	args := append([]uintptr{uintptr(unsafe.Pointer(name))}, vssGUIDArgs(&r.out.null)...)
	hr = r.bc.call(vAddToSnapshotSet, append(args, uintptr(unsafe.Pointer(&r.out.id)))...)
	runtime.KeepAlive(name)
	return r.out.id, true, hr
}

// writers reads every writer's state after the snapshot.
func (r *vssRequester) writers() ([]vssWriter, error) {
	if err := r.async(vGatherWriterStatus, "GatherWriterStatus"); err != nil {
		return nil, err
	}
	defer r.bc.call(vFreeWriterStatus)
	o := &r.out
	if err := vssFailed("GetWriterStatusCount", r.bc.call(vGetWriterStatusCount, uintptr(unsafe.Pointer(&o.count)))); err != nil {
		return nil, err
	}
	writers := []vssWriter{}
	for i := uint32(0); i < o.count; i++ {
		o.name = nil
		v := r.bc.call(vGetWriterStatus, uintptr(i), uintptr(unsafe.Pointer(&o.instance)), uintptr(unsafe.Pointer(&o.writer)),
			uintptr(unsafe.Pointer(&o.name)), uintptr(unsafe.Pointer(&o.state)), uintptr(unsafe.Pointer(&o.failure)))
		if v != 0 {
			return nil, vssFailed("GetWriterStatus", v)
		}
		w := vssWriter{Name: windows.UTF16PtrToString(o.name), State: vssWriterStateName(o.state)}
		if o.failure != 0 {
			w.Failure = vssHR(o.failure)
		}
		if o.name != nil {
			procSysFreeString.Call(uintptr(unsafe.Pointer(o.name)))
			o.name = nil
		}
		writers = append(writers, w)
	}
	return writers, nil
}

// device is the shadow device of one snapshot.
func (r *vssRequester) device(snapshot windows.GUID) (string, uint32) {
	r.out.id = snapshot
	v := r.bc.call(vGetSnapshotProperties, append(vssGUIDArgs(&r.out.id), uintptr(unsafe.Pointer(&r.out.prop)))...)
	if v != 0 {
		return "", v
	}
	device := windows.UTF16PtrToString(r.out.prop.DeviceObject)
	if r.free != nil {
		r.free.Call(uintptr(unsafe.Pointer(&r.out.prop)))
	}
	r.out.prop = vssSnapshotProp{}
	return device, 0
}

// finish ends the backup: BackupComplete after a stream that was read to
// its end, also when a stop comes meanwhile, AbortBackup otherwise. Its
// result never decides the run.
func (r *vssRequester) finish(complete bool) {
	switch {
	case complete:
		if err := r.async(vBackupComplete, "BackupComplete"); err != nil {
			r.logf("%v", err)
		}
	case r.started:
		r.bc.call(vAbortBackup)
	}
	r.release()
}

func (r *vssRequester) release() {
	if r.bc.p != nil {
		r.bc.call(vRelease)
		r.bc.p = nil
	}
}
