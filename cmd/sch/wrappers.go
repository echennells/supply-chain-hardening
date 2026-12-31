//go:build linux || darwin || windows

package main

import (
	"errors"
	"fmt"
	"io"
	filepath "path"
	"slices"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/plan"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	unix "github.com/echennells/supply-chain-hardening/internal/sys"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/wrapper"
)

// Keep the actual tools where their installers expect them. A private PATH
// directory also works with --home-only and toolchain managers. Each copy is
// an ordinary recorded file, removed only while its digest still matches.
func wrapperSteps(r *trust.Resolver, pol trust.Policy, home string, own *plan.Owner, f flags, path string, pr probe.Result) ([]plan.Step, []string, error) {
	if own.UID == 0 || strings.Contains(home, ":") {
		return nil, nil, errors.New("--wrappers requires an ordinary user and a home without a colon")
	}
	dir := wrapper.Dir(home)
	// Refreshing wrappers must not silently turn off a previously chosen
	// firewall or silently switch to a different helper on the current PATH.
	var previous string
	// The home may be reached through a link, which DirectoryAbsent does not follow.
	h, err := r.OpenDir(home, pol)
	if err != nil {
		return nil, nil, err
	}
	real := h.Path()
	h.Close()
	if !r.DirectoryAbsent(wrapper.Dir(real)) {
		if err := wrapper.CheckDir(r, pol, home, own.UID); err != nil {
			return nil, nil, err
		}
	}
	if f.intel == "" {
		f.intel = "none"
		if _, _, err := r.Look(filepath.Join(dir, wrapper.PolicyFile)); err == nil {
			prior, err := wrapper.ReadPolicy(r, pol, home, own.UID)
			if err != nil {
				return nil, nil, err
			}
			f.intel, previous = prior.Intel, prior.Firewall
		} else {
			for _, name := range wrapper.Tools {
				if _, _, err := r.Look(filepath.Join(dir, name)); err == nil {
					return nil, nil, errors.New("wrapper policy missing; explicitly choose --intel=sfw or --wrappers --intel=none to restore it")
				}
			}
		}
	}
	settings := wrapper.Policy{Hours: f.opts.ReleaseAgeHours, Intel: f.intel}
	if pr.DenoVersion != nil {
		settings.Deno = pr.DenoVersion.String()
	}
	if pr.ComposerVersion != nil {
		settings.Composer = pr.ComposerVersion.String()
	}
	projects := probe.NewProjectPaths(r, home, probe.UserWorkDir())
	path = wrapper.Unwrapped(path, home)
	if f.intel == "sfw" {
		helper, err := wrapper.Target(r, pol, path, "sfw")
		if err != nil {
			return nil, nil, err
		}
		if helper == "" {
			return nil, nil, errors.New("--intel=sfw needs an existing trusted sfw on PATH")
		}
		if previous != "" && previous != helper {
			return nil, nil, errors.New("sfw changed location; review it and explicitly use --intel=sfw to select the new path")
		}
		if !projects.OutsideProject(helper) {
			return nil, nil, errors.New("use a trusted sfw outside project directories")
		}
		settings.Firewall = helper
	}
	// A tool that sch does not take is named, and the others get their wrappers.
	// Homebrew's folders, for one, are open to all administrators of a Mac.
	var selected, notes []string
	odd := false
	for _, name := range wrapper.Tools {
		_, _, existingErr := r.Look(filepath.Join(dir, name))
		existing := existingErr == nil
		if name == "npm" && f.intel != "sfw" && !existing {
			continue
		}
		tool, err := wrapper.Target(r, pol, path, name)
		if err == nil && tool != "" && !projects.OutsideProject(tool) {
			err = errors.New("it is inside a project directory")
		}
		switch {
		case tool == "" && !existing:
			odd = odd || err != nil
			continue
		case tool == "":
			// Its copy stays current, so that nothing old is left first on PATH.
			notes = append(notes, name+" is not on PATH any more. Its wrapper stays in ~/.sch/bin and answers that")
		case err != nil && existing:
			notes = append(notes, fmt.Sprintf("the wrapper of %s will not start %s: %s", name, trust.Quote(tool), trust.Quote(err.Error())))
		case err != nil:
			notes = append(notes, fmt.Sprintf("no wrapper for %s, which sch does not take: %s", trust.Quote(tool), trust.Quote(err.Error())))
			continue
		case name == "composer" && !f.opts.AgentHost && !existing:
			// Decision 76: a person approves a project's plugins once. There is
			// no such approval yet, so a wrapper would block them for good.
			notes = append(notes, "no wrapper for Composer: it would block the plugins of every project, with no way to allow them for one. --agent-host installs it")
			continue
		}
		selected = append(selected, name)
	}
	if odd {
		notes = append(notes, "PATH has entries that sch does not follow, such as an empty or a relative one. A tool found only there gets no wrapper")
	}
	if f.intel == "sfw" && !slices.Contains(selected, "npm") && !slices.Contains(selected, "cargo") {
		return nil, nil, errors.New("--intel=sfw requires npm or cargo on PATH")
	}
	if len(selected) == 0 {
		if f.autoWrappers {
			return nil, append(notes, "--agent-host found no eligible tools for personal wrappers on PATH. Reapply after installing Bun, bunx, Cargo, Composer or Deno"), nil
		}
		return nil, nil, errors.New("no supported package manager found on PATH for the requested wrappers")
	}
	exe, err := selfPath()
	if err != nil {
		return nil, nil, err
	}
	h, err = r.OpenFile(exe, pol)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot copy sch from an untrusted location: %w", err)
	}
	defer h.Close()
	if h.Info().Size <= 0 || h.Info().Size > plan.MaxPlanBytes {
		return nil, nil, errors.New("unexpected sch executable size")
	}
	body, err := io.ReadAll(io.NewSectionReader(h.File(), 0, h.Info().Size))
	if err != nil || int64(len(body)) != h.Info().Size {
		return nil, nil, errors.New("cannot read the complete sch executable")
	}
	binary := string(body)
	data := settings.Marshal()
	if parsed, e := wrapper.Parse([]byte(data)); e != nil || parsed != settings {
		return nil, nil, errors.New("cannot record the wrapper policy")
	}
	var steps []plan.Step
	add := func(name, mode, reason string, content *string) {
		steps = append(steps, plan.Step{Op: plan.WriteFile, Dest: filepath.Join(dir, name), Content: content, Mode: mode, Owner: own, Reason: reason, WrapperFile: true})
	}
	// The policy first: a run that is cut off then leaves nothing that the next
	// one cannot read.
	add(wrapper.PolicyFile, "0600", "personal wrapper policy", &data)
	for _, name := range selected {
		add(name, "0700", wrapper.Description(name, settings), &binary)
	}
	if f.autoWrappers {
		notes = append(notes, "--agent-host selects personal wrappers for this account only. Use --wrappers=false to skip installation or refresh")
	}
	notes = append(notes, `activate with sch exec -- COMMAND or export PATH="$HOME/.sch/bin:$PATH" in the target session and run sch verify. Direct paths skip wrappers`)
	if f.intel == "sfw" {
		notes = append(notes, "Socket Firewall checks npm and Cargo downloads using an external service. A missing helper stops the protected command; cached packages are not screened")
	}
	return steps, notes, nil
}

func wrapperPlan(r *trust.Resolver, pol trust.Policy, home string, own *plan.Owner, f flags, pr probe.Result) ([]plan.Step, []string, error) {
	if !f.wrappers {
		if own.UID == 0 && f.opts.AgentHost {
			return nil, []string{"--agent-host skips personal wrappers as root. Run sch preflight --home-only --wrappers as the agent account to preview them"}, nil
		}
		if own.UID != 0 {
			if _, _, err := r.Look(filepath.Join(wrapper.Dir(home), wrapper.PolicyFile)); err == nil {
				return nil, []string{"this apply leaves existing wrappers and their policy unchanged. Use --wrappers to refresh them"}, nil
			}
		}
		return nil, nil, nil
	}
	if unix.Geteuid() == 0 {
		return nil, nil, errors.New("root cannot install personal wrappers")
	}
	return wrapperSteps(r, pol, home, own, f, probe.UserEnv()["PATH"], pr)
}
