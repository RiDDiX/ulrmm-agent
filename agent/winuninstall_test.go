// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"os"
	"strings"
	"testing"
)

func TestUninstallArgv(t *testing.T) {
	const (
		system = `C:\Windows\System32`
		cmd    = system + `\cmd.exe`
		msi    = system + `\msiexec.exe`
		ur     = `C:\Program Files\UrBackup\Uninstall.exe`
		inn    = `C:\Program Files (x86)\Vendor App\unins000.exe`
		app    = `C:\Program Files\App\Uninstall.exe`
		pkg    = `D:\Installer Cache\App.msi`
		bat    = `C:\Program Files (x86)\App\remove.bat`
		script = `D:\Vendor App\uninstall.CMD`
		guid   = `{07609D43-D518-4E77-856E-D1B316D1B8A8}`
	)
	files := []string{ur, inn, app, msi, pkg, bat, script, cmd, system + `\rundll32.exe`,
		`C:\Program.exe`, `D:\a.exe`, `D:\a.exe tool.exe`, `D:\A & B\bad.cmd`}
	env := []string{`=C:=C:\x`, `programfiles=C:\Program Files`, `SystemRoot=C:\Windows`, `AMP=a&b`}
	check := func(path string) error {
		for _, file := range files {
			if strings.EqualFold(path, file) {
				return nil
			}
		}
		return os.ErrNotExist
	}
	for _, tc := range []struct{ name, command, exe, line string }{
		{"UrBackup", `C:\Program Files\UrBackup\Uninstall.exe`, ur, `"C:\Program Files\UrBackup\Uninstall.exe"`},
		{"Inno", inn + ` /SILENT /NORESTART`, inn, `"` + inn + `" /SILENT /NORESTART`},
		{"longest file", `D:\a.exe tool.exe /S`, `D:\a.exe tool.exe`, `"D:\a.exe tool.exe" /S`},
		{"exe argument", ur + ` /target file.exe`, ur, `"` + ur + `" /target file.exe`},
		{"quoted", `"` + app + `"`, app, `"` + app + `"`},
		{"quoted silent", `"` + app + `" /S`, app, `"` + app + `" /S`},
		{"quoted config", `"` + app + `" /uninstall /config="C:\Program Files\App\cfg.ini"`, app, `"` + app + `" /uninstall /config="C:\Program Files\App\cfg.ini"`},
		{"literal metacharacters", app + ` /log="a&b" | ; >`, app, `"` + app + `" /log="a&b" | ; >`},
		{"expanded", `%ProgramFiles%\App\Uninstall.exe`, app, `"` + app + `"`},
		{"quoted variable", `"%ProgramFiles%\App\Uninstall.exe" /name="%ProgramFiles%"`, app, `"` + app + `" /name="C:\Program Files"`},
		{"literal percent", app + ` /a=50% /b=%NONE% %% /c=%programfiles%`, app, `"` + app + `" /a=50% /b=%NONE% %% /c=C:\Program Files`},
		{"MSI install", "MsiExec.exe /I" + guid, msi, `"` + msi + `" /X` + guid + ` /qn /norestart`},
		{"MSI remove", "MsiExec.exe /X" + guid, msi, `"` + msi + `" /X` + guid + ` /qn /norestart`},
		{"MSI quoted", `"MsiExec.exe" /I` + guid + ` /norestart`, msi, `"` + msi + `" /X` + guid + ` /norestart /qn`},
		{"MSI flags", "msiexec /x " + guid + " /QN /NORESTART /qn /norestart", msi, `"` + msi + `" /X ` + guid + " /QN /NORESTART"},
		{"MSI UI", `"` + msi + `" /i "` + pkg + `" /qb!`, msi, `"` + msi + `" /X "` + pkg + `" /qb! /norestart`},
		{"MSI quiet", `msiexec /X` + guid + ` /quiet`, msi, `"` + msi + `" /X` + guid + ` /quiet /norestart`},
		{"MSI property", `msiexec /X` + guid + ` NOTE="a /qn /norestart  b"`, msi, `"` + msi + `" /X` + guid + ` NOTE="a /qn /norestart  b" /qn /norestart`},
		{"MSI file", pkg + ` /passive`, msi, `"` + msi + `" /X "` + pkg + `" /passive /norestart`},
		{"system tool", `rundll32.exe "D:\App Dir\remove.dll",Remove`, system + `\rundll32.exe`, `"` + system + `\rundll32.exe" "D:\App Dir\remove.dll",Remove`},
		{"bare rundll32", `RunDll32 C:\PROGRA~2\COMMON~1\Ctor.dll,LaunchSetup "C:\Program Files (x86)\App\setup.exe" -l0x9`, system + `\rundll32.exe`,
			`"` + system + `\rundll32.exe" C:\PROGRA~2\COMMON~1\Ctor.dll,LaunchSetup "C:\Program Files (x86)\App\setup.exe" -l0x9`},
		{"INF variable", `%SystemRoot%\System32\rundll32.exe advpack.dll,LaunchINFSection %SystemRoot%\INF\app.inf,Uninstall`, system + `\rundll32.exe`,
			`"` + system + `\rundll32.exe" advpack.dll,LaunchINFSection C:\Windows\INF\app.inf,Uninstall`},
		{"MSI dashes", `msiexec -x ` + guid + ` -quiet`, msi, `"` + msi + `" /X ` + guid + ` -quiet /norestart`},
		{"bat variable", bat + ` "%ProgramFiles%"`, cmd, cmd + ` /D /V:OFF /S /C ""` + bat + `" "C:\Program Files""`},
		{"bat", bat + ` arg1`, cmd, cmd + ` /D /V:OFF /S /C ""` + bat + `" arg1"`},
		{"cmd", `"` + script + `" "a b"`, cmd, cmd + ` /D /V:OFF /S /C ""` + script + `" "a b""`},
		{"cmd no args", script, cmd, cmd + ` /D /V:OFF /S /C ""` + script + `""`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			argv, line, err := uninstallArgv(tc.command, system, env, check)
			if err != nil || len(argv) != 1 || argv[0] != tc.exe || line != tc.line {
				t.Fatalf("got %q, %q, %v; want %q, %q", argv, line, err, tc.exe, tc.line)
			}
		})
	}

	for _, tc := range []struct{ command, reason string }{
		{"", "missing"},
		{`"%NONE%\a.exe"`, "invalid uninstall path"},
		{bat + ` %AMP%`, "unsafe batch"},
		{`%ProgramFiles%\Gone App\uninstall.exe /S`, `C:\Program Files\Gone App\uninstall.exe`},
		{`"D:\Missing App\gone.exe"`, `D:\Missing App\gone.exe`},
		{`"` + ur, "invalid quoted"},
		{`"` + ur + `"oops`, "invalid quoted"},
		{`C:\App\remove.ps1`, "unsupported"},
		{`..\remove.exe`, "invalid uninstall path"},
		{cmd + ` /C other.exe`, "shell is not an uninstaller"},
		{`D:\A & B\bad.cmd`, "unsafe batch"},
		{`\\host\share\remove.exe`, "invalid uninstall path"},
		{`msiexec.exe /qn`, "missing MSI"},
		{`msiexec.exe /I{abc} /X{def}`, "multiple MSI"},
		{`msiexec.exe /X "a`, "unclosed"},
		{script + ` "unclosed`, "unsafe batch"},
		{ur + "\r\nother", "control"},
		{bat + "\x00", "control"},
	} {
		argv, line, err := uninstallArgv(tc.command, system, env, check)
		if err == nil || !strings.Contains(err.Error(), tc.reason) || argv != nil || line != "" {
			t.Errorf("%q: got %q, %q, %v; want %q", tc.command, argv, line, err, tc.reason)
		}
	}
	for _, meta := range "&|;<>^%!" {
		if _, _, err := uninstallArgv(bat+" arg "+string(meta)+" more", system, env, check); err == nil {
			t.Errorf("accepted batch metacharacter %c", meta)
		}
	}
}
