//go:build linux || darwin || windows

package verify

import (
	"errors"
	"fmt"
	"maps"
	filepath "path"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/root"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
	"github.com/echennells/supply-chain-hardening/internal/wrapper"
)

// WrapperPath validates the proposed child PATH using verify's static checks.
// Never run a tool or an agent to decide whether activation is safe. The notes
// name tools that sch gave no wrapper, which the program can still start.
func WrapperPath(opts Options) (string, []string, error) {
	if opts.EUID == 0 || opts.Home == "" || strings.Contains(opts.Home, ":") || opts.Resolver == nil {
		return "", nil, errors.New("personal wrappers require an ordinary account with a usable home")
	}
	inner := wrapper.Unwrapped(opts.Env["PATH"], opts.Home)
	if inner == "" {
		return "", nil, errors.New("no underlying tool directories on PATH")
	}
	path := wrapper.Dir(opts.Home) + ":" + inner
	c := runCtx{opts: opts, env: maps.Clone(opts.Env), report: &Report{}}
	c.env["PATH"] = path
	c.xdg = c.resolveXDG()
	c.loadUserRecords()
	if len(c.userRecNotes) != 0 {
		return "", nil, errors.New(c.userRecNotes[0])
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
		return "", nil, errors.New(c.policyGap)
	}
	var notes []string
	for _, name := range wrapper.Tools {
		if why := c.wrapperless[name]; why != "" {
			notes = append(notes, why)
			continue
		}
		if gap := c.wrapperGaps[name]; gap != "" {
			return "", nil, fmt.Errorf("%s: %s", name, gap)
		}
	}
	if len(c.wrapped) == 0 {
		return "", nil, errors.New("no active wrappers recorded for this account. Preview sch preflight --home-only --wrappers first")
	}
	return path, notes, nil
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
	c.wrapperless, c.wrapperOld = map[string]string{}, map[string]bool{}
	self, selfErr := c.ownDigest()
	for _, name := range wrapper.Tools {
		_, tracked := rec.Files[filepath.Join(dir, name)]
		// npm needs one only for the firewall. Composer has one on an agent's
		// machine (decision 76).
		enabled := tracked || name != "npm" && (name != "composer" || rec.Intent.AgentHost) || name == "npm" && spec.Intel == "sfw"
		target, err := wrapper.Target(r, c.opts.Policy, c.env["PATH"], name)
		entry, entryErr := safefs.Inspect(d, name)
		if target == "" && (entryErr == nil && entry.Kind == safefs.Missing || tracked && entryErr == nil && recorded(name, entry, 0700)) {
			continue // no such tool, and nothing foreign in its place
		}
		if !tracked && !c.wrapperFirst[name] {
			if !enabled {
				continue
			}
			if err != nil || !c.projects.OutsideProject(target) {
				c.wrapperless[name] = fmt.Sprintf("%s has no wrapper: sch does not take %s, or cannot tell which one PATH names", name, trust.Quote(target))
				continue
			}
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
			if entryErr != nil || !recorded(name, entry, 0700) {
				gap = "wrapper differs from the installation record"
			} else if (name == "npm" || name == "cargo") && spec.Intel == "sfw" {
				if sfw, e := wrapper.Target(r, c.opts.Policy, filepath.Dir(spec.Firewall), "sfw"); e != nil || sfw == "" || !c.projects.OutsideProject(sfw) {
					gap = "Socket Firewall requested but sfw is missing or untrusted"
				}
			}
		}
		if gap != "" {
			c.wrapperGaps[name] = gap
		} else if name != "npm" || spec.Intel == "sfw" {
			c.wrapped[name] = true
			c.wrapperOld[name] = selfErr == nil && entry.SHA256 != self
		}
	}
}

// ownDigest is that of the running sch. A wrapper is a copy of the one that
// installed it, and stays that until the next apply with wrappers.
func (c *runCtx) ownDigest() ([32]byte, error) {
	if c.opts.Self == "" {
		return [32]byte{}, errors.New("not known")
	}
	d, err := c.opts.Resolver.OpenDir(filepath.Dir(c.opts.Self), c.opts.Policy)
	if err != nil {
		return [32]byte{}, err
	}
	defer d.Close()
	e, err := safefs.Inspect(d, filepath.Base(c.opts.Self))
	if err == nil && e.Kind != safefs.Regular {
		err = errors.New(safefs.NotRegular(e.Kind))
	}
	return e.SHA256, err
}

func (c *runCtx) checkWrapperRows() {
	if c.policyGap != "" {
		c.report.add(StatusGAP, EvidencePresent, "personal wrapper policy", c.policyGap, rowMeta{class: ClassConfig, skipTools: true})
	}
	for _, name := range wrapper.Names {
		prot := name + " PATH wrapper"
		switch {
		case c.wrapped[name] && c.wrapperWeak(name) != "":
			c.report.add(StatusWEAK, EvidenceStatic, prot, "First on PATH, but "+c.wrapperWeak(name), rowMeta{skipTools: true})
		case c.wrapperless[name] != "":
			c.report.add(StatusGAP, EvidencePresent, prot, c.wrapperless[name], rowMeta{class: ClassToolchain, skipTools: true})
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

// againWithWrappers repeats the recorded apply and refreshes the wrappers, which
// only --wrappers or --agent-host does.
func (c *runCtx) againWithWrappers() string {
	s := strings.Replace(c.report.again(), " --wrappers=false", "", 1)
	if !strings.Contains(s, " --agent-host") {
		s += " --wrappers"
	}
	return s
}

func (c *runCtx) useWrappers() string {
	return strings.Replace(wrapperAdvice, "COMMAND", c.againWithWrappers(), 1)
}

// wrapperWeak is what keeps an active wrapper from doing all it is there for.
func (c *runCtx) wrapperWeak(name string) string {
	again := ". Run " + c.againWithWrappers() + " again"
	made, now := c.wrapperPolicy.Deno, c.denoVer
	if name == "composer" {
		made, now = c.wrapperPolicy.Composer, c.composerVer
	}
	switch {
	case c.wrapperOld[name]:
		return "it is a copy of another build of sch" + again
	case name == "bunx" && !wrapper.BunxTakesFlag(c.bunVer):
		return "bunx before 1.1.44 ignores --no-install, and sch found no newer version"
	case name == "deno" && now == nil:
		return "sch could not confirm Deno's version. Without it the wrapper adds no flags, and refuses deno x"
	case (name == "deno" || name == "composer") && now != nil && !wrapper.Fits(name, made, now):
		return fmt.Sprintf("%s has another version now (%s) than when it was made", name, now) + again
	case name == "deno" && !wrapper.Fits(name, "2.8.3", now):
		return fmt.Sprintf("Deno %s takes a wait for few commands or none, and cannot leave out install scripts for x, which the wrapper refuses", now)
	case name == "composer" && now != nil && !wrapper.Fits(name, "2.2.0", now):
		return fmt.Sprintf("Composer %s takes --no-scripts only for commands such as install and update", now)
	}
	return ""
}
