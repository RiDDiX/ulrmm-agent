// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	fsctlQueryUSNJournal = 0x000900f4
	fsctlReadUSNJournal  = 0x000900bb
)

var openByID = windows.NewLazySystemDLL("kernel32.dll").NewProc("OpenFileById")

type ntfsChanges struct {
	path, source string
	volume       *vssDevice
	cluster      int64
}

func ntfsExtents(volume windows.Handle, frn uint64) ([][2]int64, error) {
	// FILE_ID_DESCRIPTOR uses an 8-byte aligned union with a 16-byte maximum.
	var desc [24]byte
	binary.LittleEndian.PutUint32(desc[:], 24)
	binary.LittleEndian.PutUint64(desc[8:], frn)
	h, _, e := openByID.Call(uintptr(volume), uintptr(unsafe.Pointer(&desc[0])), vssFileReadAttributes,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, 0,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT)
	runtime.KeepAlive(&desc)
	handle := windows.Handle(h)
	if handle == windows.InvalidHandle {
		return nil, e
	}
	defer windows.CloseHandle(handle)
	return vssRunsOf(func(vcn int64) ([]byte, bool, error) {
		data, e := vssIoctl(handle, fsctlGetRetrievalPointers, binary.LittleEndian.AppendUint64(nil, uint64(vcn)), 16+16*1024)
		if errors.Is(e, windows.ERROR_HANDLE_EOF) {
			return nil, false, nil
		}
		if errors.Is(e, windows.ERROR_MORE_DATA) {
			return data, true, nil
		}
		return data, false, e
	})
}
func (n ntfsChanges) Changes(ctx context.Context, v *captureView) (string, error) {
	// Use the shadow's journal and FRNs together. A live journal sampled
	// after the snapshot could advance the next cursor past unbacked changes.
	data, err := vssIoctl(n.volume.h, fsctlQueryUSNJournal, nil, 128)
	if err != nil {
		return "", fmt.Errorf("query USN journal: %w", err)
	}
	cur, e := parseUSNJournal(data, n.volume.length)
	if e != nil {
		return "", e
	}
	var prev journalState
	if b, e := os.ReadFile(n.path); e == nil {
		_ = json.Unmarshal(b, &prev)
	}
	v.onSuccess(func() error { return saveState(n.path, cur) })
	v.layout["journal:"+n.source] = cur
	if reason := journalFallback("NTFS", prev, cur, nil); reason != "" {
		return "", errors.New(reason)
	}
	refs := map[uint64]bool{}
	for cursor := prev.NextUsn; cursor < cur.NextUsn; {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		in := make([]byte, 40)
		binary.LittleEndian.PutUint64(in, uint64(cursor))
		binary.LittleEndian.PutUint32(in[8:], 0xffffffff)
		binary.LittleEndian.PutUint64(in[32:], cur.UsnJournalID)
		buf, e := vssIoctl(n.volume.h, fsctlReadUSNJournal, in, 1<<20)
		if e != nil {
			return "", errors.New(journalFallback("NTFS", prev, cur, e))
		}
		cursor, e = usnRecords(buf, cursor, cur.NextUsn, refs)
		if e != nil {
			return "", e
		}
	}
	indices := map[int64]bool{0: true, (cur.Size - 1) / imagingBlock: true}
	// Include the complete MFT, mirror and allocation metadata even if no
	// journal record refers to them. Remaining allocated blocks still receive
	// a content check: USN alone cannot prove absence of raw-volume writes.
	for _, name := range []string{"$MFT", "$MFTMirr", "$Bitmap", "$LogFile"} {
		ext, found, e := vssFileRuns(strings.TrimSuffix(n.volume.name, "\\") + "\\" + name)
		if e != nil || !found {
			return "", fmt.Errorf("cannot map NTFS metadata %s", name)
		}
		if e = markExtents(indices, ext, n.cluster, cur.Size); e != nil {
			return "", e
		}
	}
	for frn := range refs {
		if e := ctx.Err(); e != nil {
			return "", e
		}
		ext, e := ntfsExtents(n.volume.h, frn)
		if e != nil {
			return "", fmt.Errorf("USN file reference no longer resolvable: %w", e)
		}
		if e = markExtents(indices, ext, n.cluster, cur.Size); e != nil {
			return "", e
		}
	}
	v.layout["changed_chunks:"+n.source] = len(indices)
	return "usn_journal", nil
}
