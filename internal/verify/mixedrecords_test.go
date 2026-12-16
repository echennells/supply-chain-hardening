//go:build linux || darwin

package verify

import (
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/root"
)

func TestReferenceMixedRecords(t *testing.T) {
	withZshenvLayer(t, false)
	sys := root.RecordDir + "/" + root.RecordName
	user := UserRecordPath("/home/u/.config")
	const active = `{"schema":"sch.root-record/v1","intent":{"applied_at":"2026-12-05T00:00:00Z","release_age_hours":48,"env_layer":true,"podman":true,"wrappers":true},"files":{}}`
	const home = `{"schema":"sch.record/v1","intent":{"applied_at":"2026-12-06T00:00:00Z","release_age_hours":48,"home_only":true},"files":{}}`
	s := d631Setup{files: map[string]string{sys: active, user: home, envLayerPath(): "export GOTOOLCHAIN=local\n"}, env: map[string]string{"GOTOOLCHAIN": "local"}}
	run := func(want string) {
		t.Helper()
		rep, _ := d631Run(t, s)
		if r := zfu3Row(rep, "env layer propagation"); r.Status != want {
			t.Errorf("propagation %+v, want %s", r, want)
		}
	}
	run(StatusOK)
	// A maintenance pass can change the requested window without
	// changing the system files. Timestamps have only second precision.
	for _, day := range []string{"2026-12-05", "2026-12-06"} {
		s.files[user] = strings.Replace(strings.Replace(home, "2026-12-06", day, 1), ":48", ":72", 1)
		rep, _ := d631Run(t, s)
		if r := zfu3Row(rep, "recorded release windows"); r.Status != StatusWEAK || rep.MinAgeHours == nil || *rep.MinAgeHours != 72 {
			t.Errorf("window disagreement on %s: %+v, hours %v", day, r, rep.MinAgeHours)
		}
		run(StatusOK)
	}
	s.files[user] = home
	delete(s.files, envLayerPath())
	run(StatusGAP)
	s.files[sys] = strings.Replace(active, `"env_layer":true`, `"env_layer":false`, 1)
	run(StatusNA)
	delete(s.files, sys)
	run(StatusNA)
	// A new full apply still expects the missing system layer after a rebuild.
	s.files[user] = strings.Replace(home, `"home_only":true`, `"home_only":false`, 1)
	rep, _ := d631Run(t, s)
	if r := zfu3Row(rep, "system layer rebuild drift"); r.Status != StatusGAP {
		t.Fatalf("full scope lost: %+v", r)
	}
}
