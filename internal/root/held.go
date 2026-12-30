//go:build linux || darwin || windows

package root

import (
	filepath "path"
	"slices"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/npmrc"
	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/selfcheck"
)

// held reads which settings that depend on a version sch's own system files
// hold already. Only whether they are there is used, no value. A file that
// cannot be read holds none: its own step says why.
func (e *Executor) held() (h render.Held) {
	read := func(op Op, path string) []byte {
		d, err := e.openAllowedDir(op, path)
		if err != nil {
			return nil
		}
		defer d.Close()
		ent, data, err := safefs.ReadFile(d, filepath.Base(path), maxConfigFile)
		if err != nil || ent.Kind != safefs.Regular || ent.Info.UID != rootUID {
			return nil
		}
		return data
	}
	for _, path := range []string{"/etc/npmrc", "/usr/etc/npmrc", "/usr/local/etc/npmrc"} {
		data := read(OpMergeNpmrc, path)
		sets := func(key string) bool {
			if npmrc.BlockSets(data, key) {
				return true
			}
			// npm config set --location=global writes the file without the marks.
			_, rewritten := npmrc.OwnBlock(data)
			return rewritten && strings.Contains("\n"+string(data), "\n"+key+"=")
		}
		h.NpmAge = h.NpmAge || sets("min-release-age")
		h.NpmAllowGit = h.NpmAllowGit || sets("allow-git")
	}
	for _, s := range envLayerSteps(nil) {
		data := read(s.op, s.dest)
		if s.op == OpMergeEnv {
			data, _, _ = envFormat(s.dest).Block(data)
		} else if !strings.Contains(string(data), "\n# Managed by ansible-supply-chain-security\n") {
			continue // somebody else's file of that name
		}
		h.NpmAge = h.NpmAge || setsVar(data, "NPM_CONFIG_MIN_RELEASE_AGE")
		h.NpmAllowGit = h.NpmAllowGit || setsVar(data, "NPM_CONFIG_ALLOW_GIT")
	}
	if data := read(OpWriteFile, RootHome+"/.yarnrc.yml"); selfcheck.Classify(selfcheck.Yarn, data) == selfcheck.Ours {
		text := "\n" + string(data)
		h.YarnAge = strings.Contains(text, "\nnpmMinimalAgeGate:")
		h.YarnHardened = strings.Contains(text, "\nenableHardenedMode: true")
	}
	return h
}

// setsVar: a line of an env file sch writes sets the variable.
func setsVar(data []byte, name string) bool {
	return slices.ContainsFunc(strings.Split(string(data), "\n"), func(l string) bool {
		return !strings.HasPrefix(l, "#") && strings.Contains(l, name+"=")
	})
}

const heldWayOut = "; to take that out for everyone, run sch remove, then sch apply"

// withHeldNotes says on the first npm file, and on root's yarn config, which
// settings stay although the versions of the person who applies would leave
// them out.
func withHeldNotes(steps []step, o Options, h render.Held) []step {
	npm := policy.NpmVersionsFromProbe(o.NpmVersions)
	var keys []string
	if h.NpmAge && !policy.NpmWritesMinReleaseAge(npm) {
		keys = append(keys, "min-release-age")
	}
	if h.NpmAllowGit && !policy.NpmWritesAllowGit(npm) {
		keys = append(keys, "allow-git")
	}
	if i := slices.IndexFunc(steps, func(s step) bool { return s.op == OpMergeNpmrc || s.op == OpMergeEnv || s.dest == envLayerPath }); i >= 0 && len(keys) > 0 {
		steps[i].note = "keeps " + strings.Join(keys, " and ") + " from an earlier apply, because the system files count for every account. Your npm " +
			npm[0].String() + " warns about it on each command until you update npm" + heldWayOut
	}
	if o.YarnVersion == "" {
		return steps
	}
	yarn, err := policy.ParseVersion(o.YarnVersion)
	if err != nil {
		return steps
	}
	keys = nil
	if h.YarnAge && !policy.YarnTakesAgeGate(&yarn) {
		keys = append(keys, "npmMinimalAgeGate")
	}
	if h.YarnHardened && !policy.YarnHasHardenedMode(&yarn) {
		keys = append(keys, "enableHardenedMode")
	}
	if i := slices.IndexFunc(steps, func(s step) bool { return s.selfCheck == selfcheck.Yarn }); i >= 0 && len(keys) > 0 {
		steps[i].note = "keeps " + strings.Join(keys, " and ") + " from an earlier apply. Your yarn " + yarn.String() +
			" does not know it, but root's may. Yarn 2 stops at a setting that it does not know" + heldWayOut
	}
	return steps
}
