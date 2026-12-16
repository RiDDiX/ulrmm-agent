// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import "errors"

// go-winpty only supplies x86 and x64 bindings.
func (t *winTerm) startWinPTY(programDir, shell string, runAsUser bool) error {
	return errors.New("Windows ARM64 terminals require ConPTY")
}
