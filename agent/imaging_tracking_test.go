// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

type fakeWriters struct {
	steps           []string
	fail, unhealthy string
}

func (op *fakeWriters) step(s string) error {
	op.steps = append(op.steps, s)
	if s == op.fail {
		return errors.New(s)
	}
	return nil
}
func (op *fakeWriters) metadata() error { return op.step("metadata") }
func (op *fakeWriters) health() ([]vssWriter, error) {
	when := "pre"
	if len(op.steps) > 1 {
		when = "post"
	}
	writers := []vssWriter{{"SQL", "STABLE", ""}, {"Hyper-V", "STABLE", ""}}
	if op.unhealthy == when {
		writers[0].State = "FAILED_AT_FREEZE"
		writers[0].Failure = "0x80042301"
	}
	return writers, op.step(when)
}
func (op *fakeWriters) prepare() error   { return op.step("prepare") }
func (op *fakeWriters) snapshot() error  { return op.step("snapshot") }
func (op *fakeWriters) succeeded() error { return op.step("succeeded") }
func (op *fakeWriters) complete() error  { return op.step("complete") }

func TestCaptureVSSWriterLifecycle(t *testing.T) {
	sequence := []string{"metadata", "pre", "prepare", "snapshot", "post", "succeeded", "complete"}
	for _, strict := range []bool{false, true} {
		for _, degraded := range []string{"", "pre", "post"} {
			op := &fakeWriters{unhealthy: degraded}
			v := newView(captureOptions{})
			warned := false
			flow := writerFlow{strict, v, func(string) { warned = true }, map[string]bool{"SQL": true}}
			err := flow.start(op)
			if strict && degraded != "" {
				if err == nil || v.success != nil || op.steps[len(op.steps)-1] != degraded {
					t.Fatalf("did not stop at %s: %v", degraded, op)
				}
				continue
			}
			if err != nil || warned != (degraded != "") || !reflect.DeepEqual(op.steps, sequence[:5]) {
				t.Fatal(err, op.steps)
			}
			if len(v.metrics.Writers) != 2 || v.metrics.Writers[1].Included || !v.metrics.Writers[0].Included {
				t.Fatal(v.metrics)
			}
			if degraded != "" && (v.metrics.Consistency != "degraded" || v.metrics.Writers[0].Error != "0x80042301") {
				t.Fatal(v.metrics)
			}
			if e := v.Finish(); e != nil || !reflect.DeepEqual(op.steps, sequence) {
				t.Fatal(e, op.steps)
			}
		}
	}
	for i, step := range sequence {
		v := newView(captureOptions{})
		op := &fakeWriters{fail: step}
		flow := writerFlow{strict: true, view: v}
		err := flow.start(op)
		if err == nil {
			err = v.Finish()
		}
		if err == nil || !reflect.DeepEqual(op.steps, sequence[:i+1]) {
			t.Fatal(i, op)
		}
	}
	v := newView(captureOptions{})
	op := &fakeWriters{}
	flow := writerFlow{strict: true, view: v}
	if err := flow.start(op); err != nil {
		t.Fatal(err)
	}
	v.Close()
	if len(op.steps) != 5 {
		t.Fatal("failed transfer acknowledged to VSS")
	}
}

func TestCaptureJournalContinuity(t *testing.T) {
	b := make([]byte, 56)
	le := binary.LittleEndian
	le.PutUint64(b, 7)
	le.PutUint64(b[8:], 50)
	le.PutUint64(b[16:], 300)
	current, e := parseUSNJournal(b, 10<<20)
	if e != nil {
		t.Fatal(e)
	}
	previous := journalState{7, 0, 100, 10 << 20}
	if reason := journalFallback("ntfs", previous, current, nil); reason != "" {
		t.Fatal(reason)
	}
	for _, test := range []struct {
		fs     string
		cur    journalState
		err    error
		reason string
	}{
		{"NTFS", journalState{8, 50, 300, 10 << 20}, nil, "UsnJournalID"},
		{"NTFS", journalState{7, 101, 300, 10 << 20}, nil, "ERROR_JOURNAL_ENTRY_DELETED"},
		{"NTFS", journalState{7, 50, 300, 11 << 20}, nil, "resized"},
		{"NTFS", journalState{7, 50, 90, 10 << 20}, nil, "backwards"},
		{"NTFS", current, syscall.Errno(1181), "ERROR_JOURNAL_ENTRY_DELETED"},
		{"NTFS", current, errors.New("deleted"), "deleted"},
		{"ReFS", current, nil, "NTFS"},
	} {
		if reason := journalFallback(test.fs, previous, test.cur, test.err); !strings.Contains(reason, test.reason) {
			t.Fatal(reason, test)
		}
	}
	for i := range b {
		if _, e := parseUSNJournal(b[:i], 1); e == nil {
			t.Fatal("accepted truncated journal")
		}
	}
	records := make([]byte, 72)
	le.PutUint64(records, 300)
	le.PutUint32(records[8:], 64)
	le.PutUint16(records[12:], 2)
	le.PutUint64(records[16:], 42)
	le.PutUint64(records[24:], 11)
	le.PutUint64(records[32:], 101)
	refs := map[uint64]bool{}
	if n, e := usnRecords(records, 100, 300, refs); n != 300 || e != nil || !refs[42] || !refs[11] {
		t.Fatal(n, e, refs)
	}
	for i := 9; i < len(records); i++ {
		if _, e := usnRecords(records[:i], 100, 300, refs); e == nil {
			t.Fatal("short record")
		}
	}
	le.PutUint16(records[12:], 3)
	if _, e := usnRecords(records, 100, 300, refs); e == nil {
		t.Fatal("unsupported journal version")
	}
	chunks := map[int64]bool{}
	if e := markExtents(chunks, [][2]int64{{511, 2}, {-1, 10}, {1536, 512}}, 4096, 10<<20); e != nil || !reflect.DeepEqual(chunks, map[int64]bool{0: true, 1: true, 3: true}) {
		t.Fatal(chunks, e)
	}
	if markExtents(chunks, [][2]int64{{-2, 1}}, 4096, 10<<20) == nil {
		t.Error("bad extent")
	}
}
func TestCaptureBitLocker(t *testing.T) {
	for _, test := range []struct {
		lock, state, method uint32
		encrypted           bool
		name                string
	}{
		{0, 0, 0, false, "none"}, {0, 1, 7, true, "XTS-AES-256"}, {1, 1, 6, true, "XTS-AES-128"}, {0, 2, 4, true, "AES-256"}} {
		s, e := parseBitLocker(test.lock, test.state, test.method)
		if e != nil || s.Locked != (test.lock == 1) || s.Encrypted != test.encrypted || s.Method != test.name {
			t.Fatal(s, e)
		}
	}
	if _, e := parseBitLocker(8, 0, 0); e == nil {
		t.Error("unknown lock state")
	}
}
func TestCaptureGPTBounds(t *testing.T) {
	for _, sector := range []int64{512, 4096} {
		b := make([]byte, sector*24)
		b[510] = 85
		b[511] = 170
		b[450] = 238
		h := b[sector:]
		copy(h, "EFI PART")
		le := binary.LittleEndian
		le.PutUint32(h[12:], 92)
		le.PutUint64(h[24:], 1)
		le.PutUint64(h[40:], 4)
		le.PutUint64(h[48:], 21)
		le.PutUint64(h[72:], 2)
		le.PutUint32(h[80:], 1)
		le.PutUint32(h[84:], 128)
		ent := b[2*sector:][:128]
		ent[0] = 1
		le.PutUint64(ent[32:], 4)
		le.PutUint64(ent[40:], 12)
		le.PutUint32(h[88:], crc32.ChecksumIEEE(ent))
		le.PutUint32(h[16:], crc32.ChecksumIEEE(h[:92]))
		layout := map[string]any{}
		parts, e := diskLayout(bytes.NewReader(b), int64(len(b)), sector, layout)
		if e != nil || len(parts) != 1 || parts[0].Offset != sector*4 || parts[0].Size != 9*sector {
			t.Fatal(parts, e)
		}
		for _, offset := range []int64{sector + 16, sector + 80, 2*sector + 56} {
			b[offset] ^= 1
			if _, e = diskLayout(bytes.NewReader(b), int64(len(b)), sector, layout); e == nil {
				t.Error("accepted corrupt GPT")
			}
			b[offset] ^= 1
		}
	}
}
