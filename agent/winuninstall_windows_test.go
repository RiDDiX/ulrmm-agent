// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	nats "github.com/nats-io/nats.go"
	"golang.org/x/sys/windows/registry"
)

func TestWindowsUninstallRegistry(t *testing.T) {
	key := fmt.Sprintf(`Software\ULRMM-Test-%d`, os.Getpid())
	k, exists, err := registry.CreateKey(registry.CURRENT_USER, key, registry.ALL_ACCESS)
	if err != nil || exists {
		t.Fatalf("create test key: exists=%t, err=%v", exists, err)
	}
	defer registry.DeleteKey(registry.CURRENT_USER, key)
	defer k.Close()
	const normal = `C:\Program Files\UrBackup\Uninstall.exe`
	const quiet = `"%ProgramFiles%\UrBackup\Uninstall.exe" /S`
	if err := k.SetStringValue("DisplayName", "UrBackup"); err != nil {
		t.Fatal(err)
	}
	if err := k.SetStringValue("UninstallString", normal); err != nil {
		t.Fatal(err)
	}
	if err := k.SetExpandStringValue("QuietUninstallString", quiet); err != nil {
		t.Fatal(err)
	}
	entry, ok := readUninstallEntry(k)
	row := entry.record()
	if !ok || row.UninstallCmd != normal || row.QuietUninstallCmd != quiet {
		t.Fatalf("registry values changed: %+v", row)
	}
}

func TestWindowsUninstallProcess(t *testing.T) {
	// The copied test executable only reports what reached it.
	if os.Getenv("ULRMM_UNINSTALL_TEST_CHILD") == "1" {
		fmt.Println("args:", strings.Join(os.Args[3:], ","))
		return
	}
	dir := filepath.Join(t.TempDir(), "Vendor App (x86)")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Remove.exe"), data, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ULRMM_UNINSTALL_TEST_CHILD", "1")
	t.Setenv("ULRMM_UNINSTALL_DIR", dir)
	run := func(command string) ([2]string, error) {
		return CMDShell("uninstall", command, 30, false, false, nil, nil, nil)
	}
	out, err := run(`%ULRMM_UNINSTALL_DIR%\Remove.exe -test.run=^TestWindowsUninstallProcess$ -- /config="C:\a b.ini" A&B`)
	if err != nil || !strings.Contains(out[0], `args: /config=C:\a b.ini,A&B`) {
		t.Fatalf("exe output %q, err=%v", out, err)
	}
	for _, ext := range []string{".cmd", ".bat"} {
		script := filepath.Join(dir, "Remove"+ext)
		if err := os.WriteFile(script, []byte("@echo batch: %~1\r\n"), 0600); err != nil {
			t.Fatal(err)
		}
		out, err := run(script + ` "two words"`)
		if err != nil || !strings.Contains(out[0], "batch: two words") {
			t.Fatalf("%s output %q, err=%v", ext, out, err)
		}
	}
}

func TestWindowsUninstallHistory(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ULRMM_UNINSTALL_DIR", dir)
	result := make(chan string, 1)
	a := apiAgent(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		result <- body["results"]
	})
	p := decodeReq(t, map[string]interface{}{
		"func": "rawcmd", "id": 7,
		"payload": map[string]string{"shell": "uninstall", "command": `%ULRMM_UNINSTALL_DIR%\missing file.exe /S`},
	})
	r := rpcReq{a: a, msg: &nats.Msg{}, p: p}
	r.run()
	select {
	case got := <-result:
		if !strings.Contains(got, filepath.Join(dir, "missing file.exe")) {
			t.Fatalf("missing path in history: %q", got)
		}
	default:
		t.Fatal("no command history result")
	}
}
