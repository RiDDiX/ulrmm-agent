// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package disklayout

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
	"unicode/utf16"
)

type Region struct {
	Offset     int64  `json:"offset"`
	Size       int64  `json:"size"`
	Type       string `json:"type"`
	ID         string `json:"guid,omitempty"`
	Label      string `json:"label,omitempty"`
	Boot       bool   `json:"boot"`
	ESP        bool   `json:"esp"`
	MSR        bool   `json:"msr"`
	Recovery   bool   `json:"recovery"`
	Attributes uint64 `json:"attributes,omitempty"`
}

func Read(reader io.ReaderAt, size, sector int64, layout map[string]any) ([]Region, error) {
	bad := errors.New("invalid or inconsistent partition table")
	if (sector != 512 && sector != 4096) || size < sector*2 || size%sector != 0 {
		return nil, bad
	}
	head := make([]byte, 2*sector)
	if _, err := reader.ReadAt(head, 0); err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	layout["size"], layout["sector_size"] = size, sector
	layout["table"] = "raw"
	if head[510] != 0x55 || head[511] != 0xaa {
		return nil, nil
	}
	layout["mbr"] = head[:512]
	layout["table"] = "mbr"
	layout["signature"] = fmt.Sprintf("%08x", le.Uint32(head[440:]))
	var regions []Region
	protective := false
	for i := 0; i < 4; i++ {
		e := head[446+16*i:]
		typ := e[4]
		if typ == 0 {
			continue
		}
		if typ == 0xee {
			protective = true
			continue
		}
		off := int64(le.Uint32(e[8:])) * sector
		length := int64(le.Uint32(e[12:])) * sector
		if off < sector || length <= 0 || off > size-length {
			return nil, bad
		}
		regions = append(regions, Region{Offset: off, Size: length, Type: fmt.Sprintf("%02x", typ), Boot: e[0] == 0x80, ESP: typ == 0xef, Recovery: typ == 0x27})
	}
	if protective {
		h := head[sector:]
		if string(h[:8]) != "EFI PART" {
			return nil, bad
		}
		n := int64(le.Uint32(h[12:]))
		if n < 92 || n > sector {
			return nil, bad
		}
		check := bytes.Clone(h[:n])
		clear(check[16:20])
		if crc32.ChecksumIEEE(check) != le.Uint32(h[16:]) || le.Uint64(h[24:]) != 1 {
			return nil, bad
		}
		first, last := le.Uint64(h[40:]), le.Uint64(h[48:])
		lba := le.Uint64(h[72:])
		count, entry := int64(le.Uint32(h[80:])), int64(le.Uint32(h[84:]))
		if count < 1 || entry < 128 || entry > 4096 || count*entry > 256<<10 || lba < 2 || first > last || last >= uint64(size/sector) || lba >= first || int64(first-lba)*sector < count*entry {
			return nil, bad
		}
		table := make([]byte, count*entry)
		if _, err := reader.ReadAt(table, int64(lba)*sector); err != nil {
			return nil, err
		}
		if crc32.ChecksumIEEE(table) != le.Uint32(h[88:]) {
			return nil, bad
		}
		layout["table"] = "gpt"
		layout["protective_mbr"] = true
		layout["gpt_header"] = h
		layout["disk_guid"] = GUID(h[56:72])
		layout["gpt_entries"] = table
		regions = nil
		for i := int64(0); i < count; i++ {
			e := table[i*entry:]
			if bytes.Equal(e[:16], make([]byte, 16)) {
				continue
			}
			start, end := le.Uint64(e[32:]), le.Uint64(e[40:])
			if start < first || end > last || end < start {
				return nil, bad
			}
			attr := le.Uint64(e[48:])
			var name []uint16
			for j := 56; j < 128; j += 2 {
				c := le.Uint16(e[j:])
				if c == 0 {
					break
				}
				name = append(name, c)
			}
			typ := GUID(e[:16])
			regions = append(regions, Region{Offset: int64(start) * sector, Size: int64(end-start+1) * sector, Type: typ, ID: GUID(e[16:32]), Label: strings.ToValidUTF8(string(utf16.Decode(name)), "?"), Boot: attr&4 != 0, ESP: typ == gptESPType, MSR: typ == gptMSRType, Recovery: typ == gptRecoveryType, Attributes: attr})
		}
	}
	layout["partitions"] = regions
	return regions, nil
}

const (
	gptESPType      = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
	gptMSRType      = "e3c9e316-0b5c-4db8-817d-f92df00215ae"
	gptRecoveryType = "de94bba4-06d1-4d40-a16a-bfd50179d6ac"
)

func GUID(b []byte) string {
	le := binary.LittleEndian
	return fmt.Sprintf("%08x-%04x-%04x-%x-%x", le.Uint32(b), le.Uint16(b[4:]), le.Uint16(b[6:]), b[8:10], b[10:16])
}
