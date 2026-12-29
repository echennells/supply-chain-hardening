package root

import (
	"time"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/render"
)

const envLayerPath = "/etc/profile.d/supply-chain-hardening.sh"

// renderAll renders every config file root may write from Options and Facts
// using the pure render package (byte-identical to v2's templates).
func renderAll(o Options, f Facts) (map[string][]byte, error) {
	now := f.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	s := render.Defaults()
	s.Decisions.NpmIgnoreExtension = true
	s.Decisions.CutoffAtLogin = true
	s.Decisions.EnvToolApprovals = true
	s.Decisions.CargoWait = true
	s.PipOnlyBinary, s.UVNoBuild = o.BlockSourceBuilds, o.BlockSourceBuilds
	s.ReleaseAgeHours = o.ReleaseAgeHours
	s.AgentHost = o.AgentHost
	s.PythonSafePath = o.PythonSafePath
	s.UVExcludeNewerEnv = o.UVExcludeNewerEnv

	rf := render.Facts{
		Now:         now,
		NpmVersions: policy.NpmVersionsFromProbe(o.NpmVersions),

		KeepScriptBlock: o.KeepScriptBlock,
		Held:            f.held,
	}
	if o.YarnVersion != "" {
		if v, err := policy.ParseVersion(o.YarnVersion); err == nil {
			rf.Yarn = &v
		}
	}
	// A per-account archive cannot establish which Composer root uses.
	// Preserve the existing macOS selection until its package checks exist.
	if f.SystemComposer.Version != nil {
		rf.Composer = f.SystemComposer.Version
	} else if useCallerComposerVersion && o.ComposerVersion != "" {
		if v, err := policy.ParseVersion(o.ComposerVersion); err == nil {
			rf.Composer = &v
		}
	}
	files, err := render.Render(s, rf)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]byte, len(files))
	for _, file := range files {
		out[file.Name] = file.Data
	}
	return out, nil
}

// renderEnvLayer renders /etc/profile.d/supply-chain-hardening.sh (for unit
// tests and callers inspecting the rendered env layer).
func renderEnvLayer(o Options, f Facts) []byte {
	files, err := renderAll(o, f)
	if err != nil {
		return nil
	}
	return files[render.ProfileEnv]
}
