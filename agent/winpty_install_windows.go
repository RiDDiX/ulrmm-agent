// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

//go:build amd64 || 386

package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	winpty "github.com/iamacarpet/go-winpty"
	"golang.org/x/sys/windows"
)

// This build's winpty.dll and winpty-agent.exe, next to the agent (fallback
// where Windows has no ConPTY). Present files stay unless force is set: a
// running terminal session keeps them loaded.
func EnsureWinPTY(programDir string, force bool) (string, error) {
	arch := runtime.GOARCH
	if st, err := os.Stat(programDir); err != nil || !st.IsDir() {
		return "", fmt.Errorf("expected install directory not found: %s", programDir)
	}
	files := []struct {
		name          string
		mode          os.FileMode
		readMsg, wMsg string
	}{
		{"winpty.dll", 0o644, "failed to read embedded DLL", "failed to write DLL"},
		{"winpty-agent.exe", 0o755, "failed to read embedded EXE", "failed to write agent"},
	}
	if !force {
		present := true
		for _, f := range files {
			if st, err := os.Stat(filepath.Join(programDir, f.name)); err != nil || !st.Mode().IsRegular() {
				present = false
			}
		}
		if present {
			return programDir, nil
		}
	}
	for _, f := range files {
		data, err := winptyFS.ReadFile("winpty_bins/" + arch + "/" + f.name)
		if err != nil {
			return "", fmt.Errorf("%s: %w", f.readMsg, err)
		}
		target := filepath.Join(programDir, f.name)
		if !force && sameSHA256(target, data) {
			continue
		}
		tmp := target + ".tmp"
		if err := os.WriteFile(tmp, data, f.mode); err != nil {
			return "", fmt.Errorf("%s: %w", f.wMsg, err)
		}
		if err := os.Rename(tmp, target); err != nil {
			os.Remove(tmp)
			return "", fmt.Errorf("%s: %w", f.wMsg, err)
		}
	}
	return programDir, nil
}

func sameSHA256(path string, data []byte) bool {
	got, err := fileSHA256(path)
	if err != nil {
		return false
	}
	want := sha256.Sum256(data)
	return got == hex.EncodeToString(want[:])
}

func (t *winTerm) startWinPTY(programDir, shell string, runAsUser bool) error {
	if runAsUser {
		sendWinTermInfo(t.nc, t.agentID, t.id, "This EOL Windows version does not support remote terminal 'Run as user'. Continuing as SYSTEM.")
	}
	if _, err := EnsureWinPTY(programDir, false); err != nil {
		return err
	}
	exe := winptyShellPath(shell, getCMDExe(), getPowershellExe())
	pty, err := winpty.OpenWithOptions(winpty.Options{
		DLLPrefix:   programDir,
		Command:     quoteCmdArg(exe),
		Dir:         termWorkDir(),
		Env:         os.Environ(),
		InitialCols: termCols,
		InitialRows: termRows,
	})
	if err != nil {
		return fmt.Errorf("winpty open failed (%v)", err)
	}
	t.pty, t.in, t.out = pty, pty.StdIn, pty.StdOut
	// winpty closes its handle on Close, the session keeps its own; without
	// one nothing would see the shell exit
	d, err := dupHandle(windows.Handle(pty.GetProcHandle()))
	if err != nil {
		close(t.pumped)
		t.cleanup()
		return fmt.Errorf("winpty process handle: %w", err)
	}
	t.proc = d
	if canNestJobs() {
		if job, err := newTermJob(); err == nil {
			if windows.AssignProcessToJobObject(job, t.proc) == nil {
				t.job = job
			} else {
				windows.CloseHandle(job)
			}
		}
	}
	if err := t.run(); err != nil {
		close(t.pumped)
		t.cleanup()
		return err
	}
	return nil
}
