// SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
// SPDX-License-Identifier: FSL-1.1-ALv2

package agent

import (
	"context"
	"strings"
	"testing"
)

func TestUnmarkedAnswerDecodedAsGrantOnly(t *testing.T) {
	body := []byte(`{"url":"https://rmm/imaging/transfers/1/","token":"t","claim":"c","expires_at":"x","network_mode":"internet","image_id":"i",
		"run":"r","config_version":7,"trigger":"schedule","stop_at":1764003600000,"run_config":{"smart":"abort","pause_max_minutes":5,"exclude_paging_files":true,"vss_writer_failure":"fail"},"file_check_seed":"0f0e",
		"hooks":[{"phase":"pre-backup","script_id":12,"code":"echo","env_vars":["A=b"]}],"nushell_enable_config":true,"deno_default_permissions":"--allow-all"}`)
	plain, err := decodeImagingClaim(body, false)
	if err != nil {
		t.Fatal(err)
	}
	if plain.Claim != "c" || plain.URL == "" || plain.Token != "t" || plain.Image != "i" || plain.Mode != "internet" {
		t.Fatalf("grant fields: %+v", plain.imagingGrant)
	}
	if plain.Run != "" || plain.Trigger != "" || plain.StopAt != nil || plain.RunConfig.Smart != "" ||
		plain.Hooks != nil || plain.NushellEnableConfig || plain.DenoDefaultPermissions != "" || plain.FileCheckSeed != "" ||
		plain.RunConfig.ExcludePagingFiles || plain.RunConfig.VSSWriterFailure != "" {
		t.Fatalf("protocol-2 keys read from an unsealed answer: %+v", plain)
	}
	sealed, err := decodeImagingClaim(body, true)
	if err != nil {
		t.Fatal(err)
	}
	if sealed.Claim != "c" || sealed.Run != "r" || sealed.Trigger != "schedule" || sealed.StopAt == nil || *sealed.StopAt != 1764003600000 ||
		sealed.RunConfig.Smart != "abort" || sealed.RunConfig.PauseMaxMinutes != 5 || len(sealed.Hooks) != 1 || sealed.Hooks[0].EnvVars[0] != "A=b" ||
		!sealed.NushellEnableConfig || sealed.DenoDefaultPermissions != "--allow-all" || sealed.FileCheckSeed != "0f0e" ||
		!sealed.RunConfig.ExcludePagingFiles || sealed.RunConfig.VSSWriterFailure != "fail" {
		t.Fatalf("sealed claim: %+v", sealed)
	}
}

func TestCaptureReprobesClaimedMethod(t *testing.T) {
	vss := ImagingCapability{Method: windowsVSSMethod, Ready: true}
	wb := ImagingCapability{Method: "windows-wbadmin-tar-v1", Reason: "Configure the local ImagingStagingVolume registry value."}
	all := []ImagingCapability{vss}
	old := imagingRunProbe
	imagingRunProbe = func(context.Context, *Agent, string, string) (ImagingCapability, []ImagingCapability, []imagingCheck) {
		return all[0], all, nil
	}
	t.Cleanup(func() { imagingRunProbe = old })
	for _, c := range []struct {
		method string
		all    []ImagingCapability
		seed   string
		reason string
	}{
		// the device switched to VSS after the wbadmin point was claimed
		{wb.Method, []ImagingCapability{vss}, "", "The backup source is no longer ready: The backup source changed."},
		{wb.Method, []ImagingCapability{vss, wb}, "", "The backup source is no longer ready: " + wb.Reason},
		{windowsVSSMethod, []ImagingCapability{vss}, "", "The server sent no file check seed."},
		{windowsVSSMethod, []ImagingCapability{vss, wb}, strings.Repeat("ab", 16), ""},
	} {
		f := newRunFake(t)
		f.sparse = true
		f.manifest.Native.Method, all = c.method, c.all
		if err := flowRun(flowAgent(t, f, []byte("data")), f, imagingClaim{FileCheckSeed: c.seed}); (err == nil) != (c.reason == "") {
			t.Fatalf("%s: %v", c.method, err)
		}
		if _, _, patches := f.snapshot(); c.reason != "" {
			if status, reason, _ := oneFinal(t, patches); status != "failed" || reason != c.reason {
				t.Errorf("%s: %s %s", c.method, status, reason)
			}
		}
	}
}
