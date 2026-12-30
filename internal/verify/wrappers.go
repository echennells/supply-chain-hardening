//go:build linux || darwin || windows

package verify

import (
	"errors"
	"fmt"
	"maps"
	filepath "path"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/wrapper"
)

// WrapperPath validates the proposed child PATH using verify's static checks.
// Never run a tool or an agent to decide whether activation is safe.
func WrapperPath(opts Options) (string, error) {
	if opts.EUID == 0 || opts.Home == "" || strings.Contains(opts.Home, ":") || opts.Resolver == nil {
		return "", errors.New("personal wrappers require an ordinary account with a usable home")
	}
	inner := wrapper.Unwrapped(opts.Env["PATH"], opts.Home)
	if inner == "" {
		return "", errors.New("no underlying tool directories on PATH")
	}
	path := wrapper.Dir(opts.Home) + ":" + inner
	c := runCtx{opts: opts, env: maps.Clone(opts.Env), report: &Report{}}
	c.env["PATH"] = path
	c.xdg = c.resolveXDG()
	c.loadUserRecords()
	if len(c.userRecNotes) != 0 {
		return "", errors.New(c.userRecNotes[0])
	}
	for _, intent := range []*root.Intent{c.userRec.Intent, c.extraHome} {
		if intent != nil {
			c.wantHours = max(c.wantHours, intent.ReleaseAgeHours)
		}
	}
	c.projects = probe.NewProjectPaths(opts.Resolver, opts.Home, opts.WorkDir)
	c.readSessionPath()
	c.unwrapSession()
	c.inspectWrappers()
	if c.policyGap != "" {
		return "", errors.New(c.policyGap)
	}
	for _, name := range wrapper.Tools {
		if gap := c.wrapperGaps[name]; gap != "" {
			return "", fmt.Errorf("%s: %s", name, gap)
		}
	}
	if len(c.wrapped) == 0 {
		return "", errors.New("no active wrappers recorded for this account. Preview sch preflight --home-only --wrappers first")
	}
	return path, nil
}

// Capture shell precedence before taking the private directory out of all
// subsequent probes. Never start a wrapper, a proxy, or a project tool just
// to check the wrapper. The regular checks still grade the underlying tool.
func (c *runCtx) unwrapSession() {
	raw, ok := c.env["PATH"]
	if !ok {
		return
	}
	inner := wrapper.Unwrapped(raw, c.opts.Home)
	if raw == inner {
		return
	}
	c.wrapperFirst = map[string]bool{}
	for _, name := range wrapper.Tools {
		i, path, _ := c.shellHit(name, nil)
		c.wrapperFirst[name] = i >= 0 && !c.pathEntries[i].project && path == filepath.Join(wrapper.Dir(c.opts.Home), name)
	}
	c.env = maps.Clone(c.env)
	c.env["PATH"] = inner
	c.pathEntries = nil
	c.readSessionPath()
}

// Check both the saved digest and current access. Existence or a matching
// filename alone says nothing about what code would be run.
func (c *runCtx) inspectWrappers() {
	if c.isRoot {
		return
	}
	dir := wrapper.Dir(c.opts.Home)
	rec := c.userRec
	if c.otherWrapperRecord != nil {
		rec = *c.otherWrapperRecord
	}
	if rec.Intent == nil || !rec.Intent.Wrappers {
		if c.wrapperFirst != nil && !c.opts.Resolver.DirectoryAbsent(dir) {
			c.report.add(StatusGAP, EvidencePresent, "personal wrapper directory", "~/.sch/bin is on PATH without a matching installation record", rowMeta{class: ClassConfig, skipTools: true})
		}
		return
	}
	c.wantWrappers = true
	c.wrapperGaps = map[string]string{}
	defer func() {
		if c.policyGap != "" {
			for _, name := range wrapper.Tools {
				if _, tracked := rec.Files[filepath.Join(dir, name)]; tracked {
					c.wrapperGaps[name] = c.policyGap
				}
			}
		}
	}()
	c.wrapped = map[string]bool{}
	r := c.opts.Resolver
	if err := wrapper.CheckDir(r, c.opts.Policy, c.opts.Home, c.opts.EUID); err != nil {
		c.policyGap = err.Error()
		return
	}
	d, err := r.OpenDir(dir, c.opts.Policy)
	if err != nil || d.Info().Perm() != 0700 || int(d.Info().UID) != c.opts.EUID {
		if d != nil {
			d.Close()
		}
		c.policyGap = "private wrapper directory missing or unsafe"
		return
	}
	defer d.Close()
	recorded := func(name string, e safefs.Entry, mode uint32) bool {
		digest, ok := root.ParseSHA256(rec.Files[filepath.Join(dir, name)].SHA256)
		return ok && e.Kind == safefs.Regular && e.Info.Perm() == mode && int(e.Info.UID) == c.opts.EUID && e.SHA256 == digest
	}
	meta, data, err := safefs.ReadFile(d, wrapper.PolicyFile, wrapper.MaxPolicyBytes)
	spec, bad := wrapper.Parse(data)
	if err != nil || bad != nil || !recorded(wrapper.PolicyFile, meta, 0600) {
		c.policyGap = "wrapper policy is missing or differs from the installation record"
		return
	}
	c.wrapperPolicy = spec
	for _, name := range wrapper.Tools {
		enabled := name != "npm" || spec.Intel == "sfw"
		_, tracked := rec.Files[filepath.Join(dir, name)]
		target, err := wrapper.Target(r, c.opts.Policy, c.env["PATH"], name)
		if !tracked && !c.wrapperFirst[name] && (!enabled || (target == "" && err == nil)) {
			continue
		}
		var gap string
		switch {
		case !tracked:
			gap = "unrecorded or newly installed tool; reapply the wrapper policy"
		case !c.wrapperFirst[name]:
			gap = "wrapper is missing, shadowed or inactive; put $HOME/.sch/bin first on PATH"
		case target == "" || err != nil:
			gap = "no trusted underlying tool on PATH"
		case !c.projects.OutsideProject(target):
			gap = "underlying tool must resolve outside project directories"
		case name == "deno" && spec.Hours < c.wantHours:
			gap = "wrapper wait is shorter than the requested minimum"
		default:
			entry, e := safefs.Inspect(d, name)
			if e != nil || !recorded(name, entry, 0700) {
				gap = "wrapper differs from the installation record"
			} else if (name == "npm" || name == "cargo") && spec.Intel == "sfw" {
				if sfw, e := wrapper.Target(r, c.opts.Policy, filepath.Dir(spec.Firewall), "sfw"); e != nil || sfw == "" || !c.projects.OutsideProject(sfw) {
					gap = "Socket Firewall requested but sfw is missing or untrusted"
				}
			}
		}
		if gap != "" {
			c.wrapperGaps[name] = gap
		} else if enabled {
			c.wrapped[name] = true
		}
	}
}

// Deno 2.8.2 accepts the npmrc setting but rejects the flags on x and info.
// See the real-tool checks in tests/wrappers/README.md.
var denoWrapperFlags = policy.MustVersion("2.8.3")

func (c *runCtx) checkWrapperRows() {
	if c.policyGap != "" {
		c.report.add(StatusGAP, EvidencePresent, "personal wrapper policy", c.policyGap, rowMeta{class: ClassConfig, skipTools: true})
	}
	for _, name := range wrapper.Names {
		prot := name + " PATH wrapper"
		switch {
		case name == "deno" && c.wrapped[name] && c.denoVer == nil:
			c.report.add(StatusWEAK, EvidenceStatic, prot, "Wrapper first on PATH. Could not confirm Deno version for x and info. Use Deno 2.8.3 or newer.", rowMeta{skipTools: true})
		case name == "deno" && c.wrapped[name] && c.denoVer.Less(denoWrapperFlags):
			detail := fmt.Sprintf("Wrapper first on PATH. Deno %s may reject --ignore-scripts on x and --minimum-dependency-age on info. Use Deno 2.8.3 or newer. No retry without these flags.", c.denoVer)
			c.report.add(StatusWEAK, EvidenceStatic, prot, detail, rowMeta{skipTools: true})
		case c.wrapped[name]:
			detail := wrapper.Description(name, c.wrapperPolicy) + ". Recorded executable first on PATH; invocation not observed"
			if c.wrapperPolicy.Intel == "sfw" && (name == "npm" || name == "cargo") {
				detail += ". sfw present; service and cache coverage untested"
			}
			c.report.add(StatusOK, EvidenceStatic, prot, detail, rowMeta{skipTools: true})
		case c.wrapperGaps[name] != "":
			c.report.add(StatusGAP, EvidencePresent, prot, c.wrapperGaps[name], rowMeta{class: ClassConfig, skipTools: true})
		case c.wantWrappers && c.wrapperGaps == nil:
			c.report.add(StatusGAP, EvidencePresent, prot, "cannot confirm wrappers for this record", rowMeta{class: ClassToolchain, skipTools: true})
		default:
			c.report.add(StatusNA, EvidenceByDesign, prot, "no personal wrapper selected for this tool", rowMeta{skipTools: true})
		}
	}
}
