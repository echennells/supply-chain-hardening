//go:build linux || darwin || windows

package verify

import (
	"crypto/sha256"
	"errors"
	filepath "path"
	"slices"
	"strings"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/plan"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/selfcheck"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

const rootHomeScope = "in root's home only"

// RunRootHome compares the built-in root home plan with its personal record.
// Only the planner supplies file names. There is no discovery or execution
// of tools here, even when the report contains a matching file for a tool.
func RunRootHome(r *trust.Resolver, home string, p *plan.Plan, now time.Time, shell map[string]string) (Report, error) {
	pol := trust.RootCallerReadOnly()
	h, err := r.OpenDir(home, pol)
	if err != nil {
		return Report{}, errors.New("cannot check HOME under the read-only home rules")
	}
	base := h.Path()
	pendingErr := safefs.CheckPending(h)
	h.Close()
	if base == "/" {
		return Report{}, errors.New("HOME resolves to the filesystem root")
	}
	read := func(path string, limit int64) ([]byte, bool) {
		d, err := r.OpenDir(filepath.Dir(path), pol)
		if err != nil {
			return nil, false
		}
		defer d.Close()
		if d.Path() != base && !strings.HasPrefix(d.Path(), base+"/") {
			return nil, false
		}
		data, _, ok := readRootFileAt(d, filepath.Base(path), limit)
		return data, ok
	}
	rep := Report{Surface: "role", Scope: rootHomeScope, ExplainedIn: "docs/v3/not-confirmed.md", Generated: reportTimestamp(now)}
	var rec root.Record
	if pendingErr != nil {
		rep.add(StatusGAP, EvidencePresent, "hardening user record", pendingErr.Error(), rowMeta{class: ClassConfig, skipTools: true})
	} else if raw, ok := read(UserRecordPath(filepath.Join(home, ".config")), 1<<20); ok {
		if parsed, err := root.ParseRecord(raw); err == nil {
			rec = parsed
		}
	}
	if i := rec.Intent; i != nil {
		if day, ok := formatAppliedDay(i.AppliedAt); ok {
			rep.DeclaredIntentRecorded = &day
		}
		if i.ReleaseAgeHours > 0 {
			rep.MinAgeHours = &i.ReleaseAgeHours
		}
	}
	file := rowMeta{class: ClassConfig, skipTools: true}
	seen, labels := map[string]bool{}, map[string]bool{}
	for _, step := range p.Steps {
		if step.Op == plan.EnsureDir {
			continue
		}
		tool := rootHomeTool(step)
		if tool == "" {
			return Report{}, errors.New("unrecognized built-in home file")
		}
		label := tool + " home file " + filepath.Base(step.Dest)
		if labels[label] { // bun: the same name in two folders
			label = tool + " home file " + strings.TrimPrefix(step.Dest, home+"/")
		}
		labels[label] = true
		limit := int64(4 << 20)
		if step.Merge != "" {
			// Compare the entire file that apply can merge and remove can restore.
			limit = plan.MaxPlanBytes
		}
		data, ok := read(step.Dest, limit)
		want, recorded := root.ParseSHA256(rec.Files[step.Dest].SHA256)
		switch {
		case !ok:
			rep.add(StatusGAP, EvidencePresent, label, "Missing or unreadable. Review sch preflight --home-only.", file)
		case !recorded:
			rep.add(StatusGAP, EvidencePresent, label, "No usable home record for this file. Review sch preflight --home-only.", file)
		case sha256.Sum256(data) != want:
			rep.add(StatusGAP, EvidencePresent, label, "File differs from the home record. Review local changes.", file)
		default:
			rep.add(StatusOK, EvidencePresent, label, "Contents match the home record. Enforcement is unconfirmed.", file)
		}
		if !seen[tool] {
			seen[tool] = true
			rep.add(StatusGAP, EvidencePresent, tool+" runtime settings", "Could not confirm because root runs no package tools. Where possible, run sch verify as the non-root account that uses the tool.", rowMeta{class: ClassToolchain, skipTools: true})
		}
	}
	for _, why := range root.Moved(shell, func(path string) bool {
		return slices.ContainsFunc(p.Steps, func(s plan.Step) bool { return s.Dest == path })
	}) {
		rep.add(StatusGAP, EvidenceStatic, rootMovedRow, why, file)
	}
	rep.Result = ComputeResult(rep.Rows, rep.meta)
	return rep, nil
}

// Use the plan's operations and managed file kinds, independent of translated
// messages, platform-specific directories and user record contents.
func rootHomeTool(s plan.Step) string {
	switch {
	case s.Op == plan.MergeNpmrc:
		return "npm"
	case s.Merge == plan.MergeGoEnv:
		return "go"
	case s.Merge == plan.MergeGemrc:
		return "rubygems"
	case s.ManagedMarker != "" && filepath.Base(s.Dest) == "cooldown.toml":
		return "cargo"
	case s.CreateOnly && filepath.Base(s.Dest) == "config.toml":
		return "poetry"
	}
	switch selfcheck.Kind(s.SelfCheck) {
	case selfcheck.PnpmYAML, selfcheck.PnpmRC:
		return "pnpm"
	case selfcheck.Yarn, selfcheck.Pip, selfcheck.UV, selfcheck.Bun, selfcheck.Bundler, selfcheck.Cargo, selfcheck.Composer:
		return s.SelfCheck
	}
	return ""
}
