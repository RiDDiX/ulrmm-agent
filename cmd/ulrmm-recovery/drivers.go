// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package main

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

func unpackPackage(dir string, data []byte, hash string) error {
	if checksum(data) != hash {
		return errors.New("driver package hash mismatch")
	}
	z, e := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if e != nil {
		return e
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		return e
	}
	defer root.Close()
	var total uint64
	inf := false
	for _, item := range z.File {
		name := strings.TrimSuffix(item.Name, "/")
		if !fs.ValidPath(name) || name == "." || strings.ContainsAny(name, "\\:") || item.UncompressedSize64 > 512<<20 || len(z.File) > 4096 {
			return errors.New("unsafe driver entry")
		}
		total += item.UncompressedSize64
		if total > 512<<20 {
			return errors.New("driver bundle exceeds limit")
		}
		if item.FileInfo().IsDir() {
			continue
		}
		if !item.Mode().IsRegular() {
			return errors.New("linked driver entry")
		}
		path, e := filepath.Localize(name)
		if e != nil {
			return e
		}
		if e = root.MkdirAll(filepath.Dir(path), 0700); e != nil {
			return e
		}
		source, e := item.Open()
		if e != nil {
			return e
		}
		f, e := root.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			source.Close()
			return e
		}
		n, e := io.Copy(f, io.LimitReader(source, int64(item.UncompressedSize64)+1))
		e = errors.Join(e, f.Close(), source.Close())
		if e != nil {
			return e
		}
		if uint64(n) != item.UncompressedSize64 {
			return io.ErrUnexpectedEOF
		}
		inf = inf || strings.EqualFold(filepath.Ext(path), ".inf")
	}
	if !inf {
		return errors.New("missing INF")
	}
	return nil
}
