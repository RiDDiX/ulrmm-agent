// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"fmt"
	"regexp"
	"strings"
)

var (
	uninstallSuffix = regexp.MustCompile(`(?i)(^(msiexec|rundll32)|\.(exe|msi|bat|cmd))([ \t]|$)`)
	uninstallPath   = regexp.MustCompile(`(?i)^[a-z]:[\\/][^:"\r\n]*\.(exe|msi|bat|cmd)$`)
)

// Only probe complete file names. In particular, never try C:\Program.exe
// for an unquoted path starting with C:\Program Files.
func splitUninstall(command string, resolve func(string) (string, error)) (string, string, error) {
	if strings.ContainsAny(command, "\x00\r\n") {
		return "", "", fmt.Errorf("invalid control character in uninstall command")
	}
	command = strings.TrimSpace(command)
	if strings.HasPrefix(command, `"`) {
		name, args, closed := strings.Cut(command[1:], `"`)
		if !closed || name == "" || (args != "" && args[0] != ' ' && args[0] != '\t') {
			return "", "", fmt.Errorf("invalid quoted uninstall path: %s", name)
		}
		path, err := resolve(name)
		return path, strings.TrimSpace(args), err
	}
	// A quote inside an unquoted command can only belong to the arguments.
	prefix := command
	if quote := strings.IndexByte(command, '"'); quote >= 0 {
		prefix = command[:quote+1]
	}
	ends := uninstallSuffix.FindAllStringIndex(prefix, -1)
	if len(ends) == 0 {
		return "", "", fmt.Errorf("missing or unsupported uninstall path: %s", prefix)
	}
	var err error
	for i := len(ends) - 1; i >= 0; i-- {
		end := ends[i][1]
		var path string
		path, err = resolve(strings.TrimRight(command[:end], " \t"))
		if err == nil {
			return path, strings.TrimSpace(command[end:]), nil
		}
	}
	return "", "", err
}

// expandVars replaces %NAME% as Windows does: unknown names stay as they are.
func expandVars(s string, env []string) string {
	var b strings.Builder
	for {
		head, rest, found := strings.Cut(s, "%")
		b.WriteString(head)
		if !found {
			return b.String()
		}
		name, tail, closed := strings.Cut(rest, "%")
		value, known := "", false
		for _, kv := range env {
			if k, v, _ := strings.Cut(kv, "="); closed && k != "" && strings.EqualFold(k, name) {
				value, known = v, true
				break
			}
		}
		if known {
			b.WriteString(value)
			s = tail
		} else {
			b.WriteByte('%')
			s = rest
		}
	}
}

// Keep the vendor's argument quoting intact. Only batch files need a shell.
func uninstallArgv(command, systemDir string, env []string, check func(string) error) ([]string, string, error) {
	msiexec := systemDir + `\msiexec.exe`
	path, args, err := splitUninstall(expandVars(command, env), func(path string) (string, error) {
		switch strings.ToLower(path) {
		case "msiexec", "msiexec.exe":
			path = msiexec
		case "rundll32", "rundll32.exe":
			path = systemDir + `\rundll32.exe`
		}
		if !uninstallPath.MatchString(path) {
			return "", fmt.Errorf("invalid uninstall path: %s", path)
		}
		if err := check(path); err != nil {
			return "", fmt.Errorf("cannot open uninstaller %s: %w", path, err)
		}
		return path, nil
	})
	if err != nil {
		return nil, "", err
	}
	base := strings.ToLower(path[strings.LastIndexAny(path, `\/`)+1:])
	switch {
	case base == "cmd.exe", base == "powershell.exe", base == "pwsh.exe":
		return nil, "", fmt.Errorf("shell is not an uninstaller: %s", path)
	case base == "msiexec.exe":
		args, err = msiUninstallArgs(args)
	case strings.HasSuffix(base, ".msi"):
		if err := check(msiexec); err != nil {
			return nil, "", fmt.Errorf("cannot open Windows Installer %s: %w", msiexec, err)
		}
		args, err = msiUninstallArgs(`/X "` + path + `" ` + args)
		path = msiexec
	}
	if err != nil {
		return nil, "", err
	}
	line := `"` + path + `"`
	if args != "" {
		line += " " + args
	}
	if strings.HasSuffix(base, ".bat") || strings.HasSuffix(base, ".cmd") {
		if strings.ContainsAny(path+args, `&|;<>^%!`) || strings.Count(args, `"`)%2 != 0 {
			return nil, "", fmt.Errorf("unsafe batch uninstall command for %s", path)
		}
		cmd := systemDir + `\cmd.exe`
		return []string{cmd}, quoteCmdArg(cmd) + ` /D /V:OFF /S /C "` + line + `"`, nil
	}
	return []string{path}, line, nil
}

// Group quoted MSI properties with their values so a switch in a value
// cannot change the action or suppress the defaults.
var (
	msiToken = regexp.MustCompile(`([^ \t"]|"[^"]*")+`)
	msiUI    = regexp.MustCompile(`^/(q[nbfr]?[!+-]*|quiet|passive)$`)
)

func msiUninstallArgs(args string) (string, error) {
	if strings.Count(args, `"`)%2 != 0 {
		return "", fmt.Errorf("unclosed quote in MSI arguments")
	}
	var action, ui, restart bool
	var out []string
	for _, token := range msiToken.FindAllString(args, -1) {
		flag := strings.ToLower(token)
		if strings.HasPrefix(flag, "-") { // msiexec takes both
			flag = "/" + flag[1:]
		}
		switch {
		case flag == "/i", flag == "/x", flag == "/package", flag == "/uninstall",
			strings.HasPrefix(flag, "/i{"), strings.HasPrefix(flag, "/x{"),
			strings.HasPrefix(flag, `/i"`), strings.HasPrefix(flag, `/x"`):
			if action {
				return "", fmt.Errorf("multiple MSI actions")
			}
			action = true
			if flag == "/package" || flag == "/uninstall" {
				token = "/X"
			} else {
				token = "/X" + token[2:]
			}
		case msiUI.MatchString(flag):
			if ui {
				continue
			}
			ui = true
		case flag == "/norestart", flag == "/promptrestart", flag == "/forcerestart":
			if restart {
				continue
			}
			restart = true
		}
		out = append(out, token)
	}
	if !action {
		return "", fmt.Errorf("missing MSI uninstall action")
	}
	if !ui {
		out = append(out, "/qn")
	}
	if !restart {
		out = append(out, "/norestart")
	}
	return strings.Join(out, " "), nil
}
