//go:build linux || darwin

package verify

import (
	"github.com/echennells/supply-chain-hardening/internal/projectscan"
	"testing"
)

func TestProjectScanExit(t *testing.T) {
	var r Report
	if r.ExitCode(false, "any") != 0 {
		t.Fatal("unexpected default")
	}
	r.ProjectScan = &projectscan.Report{Complete: true, Findings: []projectscan.Finding{{Severity: projectscan.Review}}}
	if r.ExitCode(false, "any") != 0 || r.ExitCode(true, "any") != 1 {
		t.Fatal("review should affect strict mode only")
	}
	r.ProjectScan.Findings[0].Severity = projectscan.High
	if r.ExitCode(false, "any") != 1 || r.ExitCode(false, "config") != 1 || r.ExitCode(true, "never") != 0 {
		t.Fatal("high-risk exit policy")
	}
	r.ProjectScan.Complete = false
	if r.ExitCode(false, "any") != 2 || r.ExitCode(false, "never") != 2 {
		t.Fatal("partial scan should be an operational error")
	}
}
