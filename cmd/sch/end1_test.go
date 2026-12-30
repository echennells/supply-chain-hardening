//go:build linux || darwin || windows

package main

// END1-7 (review-2d-endstate-1): a refused record was counted as refused but
// not as checked ("13 files checked, 13 changed, 1 refused" with 13 files
// written). The rule: a summary counts every refused result as refused, and
// every result but a directory's (ensure_dir, remove_dir) and a record that
// was written, removed or kept as checked, so a refused record is in both;
// and the root half's printed report (parseReportSummary) gives the totals
// the in-process report gives (report.Summary, countAllRefused). The CONTROL
// is the tree before END1-7, where the refused record is in neither checked
// total and both checks fail.

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/plan"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func TestSummaryCountsARefusedRecordAsChecked(t *testing.T) {
	ops := []string{"write_file", "merge_npmrc", "remove_file", "install_wrapper", "ensure_dir", "remove_dir", "record", opVariable}
	outcomes := []string{"created", "replaced", "unchanged", "updated", "removed", "restored", report.Refused, report.Skipped, report.Kept}
	var all []report.Result
	for _, op := range ops {
		for _, out := range outcomes {
			all = append(all, report.Result{Op: op, Dest: "/etc/" + op + "-" + out, Outcome: out, Detail: "d"})
		}
	}
	// Every subset of a sliding window, so each kind appears alone and with
	// others.
	for start := 0; start < len(all); start++ {
		for n := 1; n <= 9 && start+n <= len(all); n++ {
			rs := all[start : start+n]
			wantChecked, wantRefused := 0, 0
			for _, r := range rs {
				dir := r.Op == "ensure_dir" || r.Op == "remove_dir"
				bookkeeping := (r.Op == "record" || r.Op == opVariable) && r.Outcome != report.Refused
				if !dir && !bookkeeping {
					wantChecked++
				}
				if r.Outcome == report.Refused {
					wantRefused++
				}
			}
			checked, changed, _ := report.Summary(rs)
			refused := countAllRefused(rs)
			if checked != wantChecked || refused != wantRefused {
				t.Fatalf("%v: checked %d refused %d; want %d %d", rs, checked, refused, wantChecked, wantRefused)
			}
			var b bytes.Buffer
			report.Print(&b, rs)
			pc, pch, pr := parseReportSummary(b.String())
			if pc != checked || pch != changed || pr != refused {
				t.Fatalf("printed %q: %d %d %d; in process %d %d %d", b.String(), pc, pch, pr, checked, changed, refused)
			}
		}
	}
	// The case of the finding: thirteen files written and the record refused.
	rs := []report.Result{{Op: "record", Outcome: report.Refused, Dest: "/home/u/.config/supply-chain-hardening/record.json"}}
	for i := 0; i < 13; i++ {
		rs = append(rs, report.Result{Op: "write_file", Outcome: "created", Dest: fmt.Sprintf("/home/u/f%d", i)})
	}
	if c, ch, _ := report.Summary(rs); c != 14 || ch != 13 || countAllRefused(rs) != 1 {
		t.Fatalf("13 written, the record refused: %d checked, %d changed, %d refused", c, ch, countAllRefused(rs))
	}
}

// END1-8 (review-2d-endstate-1): the dry run's record check (userRecordCheck,
// through recordedSteps) skipped the CreateOnly files a run keeps only after
// a real run (ex.Records was empty in a dry run), so a dry run could judge a
// record the real run never writes. The rule: for any plan, the dry run and
// the real run count the same recorded steps and the same changes. The
// CONTROL is the tree before END1-8: a plan whose only successful step is a
// kept CreateOnly file counts 1 in the dry run and 0 in the real run.
func TestRecordedStepsDryRunMatchesRealRun(t *testing.T) {
	str := func(s string) *string { return &s }
	own := &plan.Owner{UID: 0, GID: 0}
	kept := plan.Step{Op: plan.WriteFile, Dest: "/home/u/kept.toml", Content: str("a = 1\n"), Owner: own, Mode: "0644", CreateOnly: true, Reason: "kept"}
	made := plan.Step{Op: plan.WriteFile, Dest: "/home/u/made.toml", Content: str("b = 1\n"), Owner: own, Mode: "0644", CreateOnly: true, Reason: "made"}
	write := plan.Step{Op: plan.WriteFile, Dest: "/home/u/write.conf", Content: str("c = 1\n"), Owner: own, Mode: "0644", Reason: "write"}
	same := plan.Step{Op: plan.WriteFile, Dest: "/home/u/same.conf", Content: str("d = 1\n"), Owner: own, Mode: "0644", Reason: "same"}
	none := func(string) bool { return false }
	for _, steps := range [][]plan.Step{{kept}, {kept, made}, {kept, write}, {same, kept}, {made}, {write, same}, {kept, made, write, same}} {
		tr := testfs.New(t)
		tr.Dirs("/home", "/home/u")
		tr.File("/home/u/kept.toml", "user = 1\n", 0, 0, 0o644)
		tr.File("/home/u/same.conf", "d = 1\n", 0, 0, 0o644)
		r, err := trust.Open(tr.Root)
		if err != nil {
			t.Fatal(err)
		}
		p := &plan.Plan{Schema: plan.Schema, Steps: steps}
		ex := &plan.Executor{Resolver: r, Policy: trust.Root(), UID: 0, GID: 0, DryRun: true}
		dn, dc := recordedSteps(ex, p, ex.Apply(p), none)
		ex.DryRun = false
		rn, rc := recordedSteps(ex, p, ex.Apply(p), none)
		r.Close()
		var names []string
		for _, s := range steps {
			names = append(names, s.Reason)
		}
		if dn != rn || dc != rc {
			t.Errorf("%v: the dry run counts %d recorded steps (changes %v), the real run %d (changes %v)", names, dn, dc, rn, rc)
		}
	}
}
