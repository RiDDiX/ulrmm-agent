// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"syscall"
)

type journalState struct {
	UsnJournalID            uint64
	FirstUsn, NextUsn, Size int64
}

func parseUSNJournal(data []byte, size int64) (journalState, error) {
	if len(data) < 56 {
		return journalState{}, errors.New("NTFS journal missing or truncated")
	}
	u := binary.LittleEndian.Uint64
	j := journalState{u(data), int64(u(data[8:])), int64(u(data[16:])), size}
	if j.FirstUsn < 0 || j.NextUsn < j.FirstUsn || j.UsnJournalID == 0 || size <= 0 {
		return j, errors.New("invalid USN boundaries")
	}
	return j, nil
}
func journalFallback(fs string, prev, cur journalState, readErr error) string {
	switch {
	case !strings.EqualFold(fs, "ntfs"):
		return "USN tracking requires NTFS"
	case errors.Is(readErr, syscall.Errno(1181)):
		return "ERROR_JOURNAL_ENTRY_DELETED: journal wrapped"
	case readErr != nil:
		return "USN journal unavailable: " + readErr.Error()
	case prev.UsnJournalID == 0:
		return "no successful USN checkpoint"
	case prev.UsnJournalID != cur.UsnJournalID:
		return "UsnJournalID changed"
	case prev.Size != cur.Size:
		return "volume resized"
	case prev.NextUsn < cur.FirstUsn:
		return "ERROR_JOURNAL_ENTRY_DELETED: journal wrapped"
	case prev.NextUsn > cur.NextUsn:
		return "USN cursor moved backwards"
	}
	return ""
}
func usnRecords(data []byte, start, end int64, refs map[uint64]bool) (int64, error) {
	le := binary.LittleEndian
	bad := errors.New("invalid or unsupported USN record")
	if len(data) < 8 {
		return 0, bad
	}
	next := int64(le.Uint64(data))
	if next <= start {
		return 0, errors.New("USN journal did not advance")
	}
	for b := data[8:]; len(b) > 0; {
		if len(b) < 60 {
			return 0, bad
		}
		n := int(le.Uint32(b))
		if n < 60 || n > len(b) || n%8 != 0 || le.Uint16(b[4:]) != 2 {
			return 0, bad
		}
		if usn := int64(le.Uint64(b[24:])); usn >= start && usn < end {
			refs[le.Uint64(b[8:])] = true
			refs[le.Uint64(b[16:])] = true
			if len(refs) > 262144 {
				return 0, errors.New("USN change set exceeds tracking window")
			}
		}
		b = b[n:]
	}
	return next, nil
}
func markExtents(dst map[int64]bool, extents [][2]int64, cluster, length int64) error {
	if cluster < 1 || length < cluster {
		return errors.New("invalid cluster size")
	}
	for _, extent := range extents {
		lcn, count := extent[0], extent[1]
		if lcn == -1 {
			continue
		}
		if lcn < 0 || count <= 0 || lcn > length/cluster-count {
			return errors.New("NTFS extent outside volume")
		}
		for i := lcn * cluster / imagingBlock; i <= ((lcn+count)*cluster-1)/imagingBlock; i++ {
			dst[i] = true
			if len(dst) > 1<<20 {
				return errors.New("USN extent map full")
			}
		}
	}
	return nil
}

type bitLockerState struct {
	Locked    bool   `json:"locked"`
	Encrypted bool   `json:"encrypted"`
	Method    string `json:"method"`
}

func parseBitLocker(lock, conversion, method uint32) (bitLockerState, error) {
	if lock > 1 || conversion > 5 {
		return bitLockerState{}, errors.New("unknown BitLocker conversion or lock state")
	}
	methods := []string{"none", "AES-128 diffuser", "AES-256 diffuser", "AES-128", "AES-256", "hardware", "XTS-AES-128", "XTS-AES-256"}
	encryption := fmt.Sprintf("method-%d", method)
	if int64(method) < int64(len(methods)) {
		encryption = methods[method]
	}
	return bitLockerState{lock == 1, conversion != 0 || lock == 1, encryption}, nil
}

type writerFlow struct {
	strict   bool
	view     *captureView
	warn     func(string)
	included map[string]bool
}

func (flow *writerFlow) report(status []vssWriter) error {
	unhealthy := ""
	var all []writerResult
	for _, w := range status {
		ok := (w.State == "STABLE" || w.State == "WAITING_FOR_BACKUP_COMPLETE") && w.Failure == ""
		result := writerResult{w.Name, w.State, w.Failure, flow.included[w.Name]}
		if ok {
			for _, old := range flow.view.metrics.Writers {
				if old.Name == w.Name && (old.Error != "" || old.State != "STABLE" && old.State != "WAITING_FOR_BACKUP_COMPLETE") {
					result = old
					break
				}
			}
		}
		all = append(all, result)
		if !ok {
			unhealthy = fmt.Sprintf("VSS writer %s: %s %s", w.Name, w.State, w.Failure)
			if !flow.strict {
				flow.warn(unhealthy)
			}
		}
	}
	flow.view.metrics.Writers = all
	if unhealthy != "" {
		flow.view.metrics.Consistency = "degraded"
		if flow.strict {
			return errors.New(unhealthy)
		}
	}
	return nil
}

// The preflight precedes the freeze, and completion is a separate callback
// invoked only after the agent has received the successful seal response.
type vssLifecycle interface {
	metadata() error
	health() ([]vssWriter, error)
	prepare() error
	snapshot() error
	succeeded() error
	complete() error
}

func (f *writerFlow) start(op vssLifecycle) error {
	f.view.metrics.Consistency = "vss"
	if e := op.metadata(); e != nil {
		return e
	}
	health := func() error {
		writers, e := op.health()
		if e != nil {
			return e
		}
		return f.report(writers)
	}
	if e := health(); e != nil {
		return e
	}
	if e := op.prepare(); e != nil {
		return e
	}
	if e := op.snapshot(); e != nil {
		return e
	}
	if e := health(); e != nil {
		return e
	}
	f.view.onSuccess(func() error {
		if e := op.succeeded(); e != nil {
			return e
		}
		return op.complete()
	})
	return nil
}
