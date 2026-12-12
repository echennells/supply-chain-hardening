package root

import (
	"slices"

	"github.com/echennells/supply-chain-hardening/internal/envfile"
	"github.com/echennells/supply-chain-hardening/internal/render"
	"github.com/echennells/supply-chain-hardening/internal/report"
	"github.com/echennells/supply-chain-hardening/internal/safefs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// ZshenvPath is the env layer on macOS (decision 33): sch's block, in the
// file every zsh reads before any other, first in it (decision 37: a line
// above it could keep zsh from it), each line setting a variable only where
// the environment does not have it (decision 35).
const ZshenvPath = "/etc/zshenv"

// EnvLayerWayOut ends every refusal of the env layer in /etc/zshenv
// (decision 36).
const EnvLayerWayOut = "pass --env-layer=false to apply without the env layer"

// zshenvRefusal is the result of a merge_env step that does not go ahead.
// For /etc/environment (Linux) it is the refusal, as before. For /etc/zshenv
// every refusal names --env-layer=false; and a host file root does not take
// as it is (host: its kind, its size, what envfile refuses in it, a .zwc
// beside it, an ACL or a mode keptModeAndGroup refuses) is, for the default
// env layer (EnvLayerDefault), left alone: kept, saying why, and the rest of
// the run goes on without the env layer (decision 36). An error of reading
// or writing it is a refusal either way.
func zshenvRefusal(s step, o Options, why string, host bool) report.Result {
	if s.dest != ZshenvPath {
		return refused(s, why)
	}
	if host && o.EnvLayerDefault {
		return report.Result{Op: string(s.op), Dest: s.dest, Outcome: report.Kept, Reason: s.reason,
			Detail: why + "; " + ZshenvNotTaken + ", so the env layer was not written and the rest was applied: to have it, change what is said here and apply again; to go without it, apply with --env-layer=false"}
	}
	if host {
		why += "; " + ZshenvNotTaken
	}
	return refused(s, why+"; "+EnvLayerWayOut)
}

// ZshenvNotTaken is in the result of a merge_env step on a host /etc/zshenv
// root does not take (zshenvRefusal), refused or kept.
const ZshenvNotTaken = "sch does not take this /etc/zshenv as it is"

// zshenvShadow is the compiled form zsh reads in place of /etc/zshenv when it
// is not older (MEASURED on macos-15: a .zwc dated in the future is read and
// the file is not).
const zshenvShadow = "zshenv.zwc"

// zshenvShadowNote (ZSH1-6): remove's result for /etc/zshenv says when a
// compiled /etc/zshenv.zwc is beside it. zsh reads that in place of the file
// when it is not older, so a .zwc compiled after an apply keeps sch's block
// in force after remove, until it is taken away. Root does not delete it:
// sch did not make it.
func zshenvShadowNote(h *trust.Handle, r report.Result) report.Result {
	m, err := safefs.Stat(h, zshenvShadow)
	note := ""
	switch {
	case err != nil:
		note = "whether a compiled /etc/zshenv.zwc is beside it could not be told: " + err.Error()
	case m.Kind != safefs.Missing:
		note = "/etc/zshenv.zwc is there, and zsh reads it in place of /etc/zshenv when it is not older: one compiled after an apply keeps sch's block in force until /etc/zshenv.zwc is taken away"
	default:
		return r
	}
	if r.Detail != "" {
		note = r.Detail + "; " + note
	}
	r.Detail = note
	return r
}

// zshenvRule allows the one op on /etc/zshenv: merging sch's block in. It is
// on the allowlist only where the env layer is the zshenv block (macOS);
// Linux's allowlist does not change.
var zshenvRule = Rule{Path: ZshenvPath, Ops: []Op{OpMergeEnv}}

// zshenvLayer says which env layer this platform has: the block in
// /etc/zshenv (macOS), or the profile.d script and /etc/environment's block
// (Linux). It is the platform's constant (recorddir_*.go), and a variable
// only so the tests run the macOS plan on Linux too; nothing else sets it.
var zshenvLayer = zshenvLayerDefault

// ZshenvLayer reports whether the env layer here is the block in /etc/zshenv.
func ZshenvLayer() bool { return zshenvLayer }

// EnvLayerFile is the file whose exports the env layer is: the profile.d
// script, or /etc/zshenv (whose block holds them).
func EnvLayerFile() string {
	if zshenvLayer {
		return ZshenvPath
	}
	return envLayerPath
}

// envLayerSteps are the env layer's steps on this platform.
func envLayerSteps(files map[string][]byte) []step {
	if zshenvLayer {
		return []step{{op: OpMergeEnv, dest: ZshenvPath, mode: envLayerMode, content: files[render.ZshenvBlock],
			reason: "the env layer for zsh (every zsh reads /etc/zshenv first)"}}
	}
	return []step{
		{op: OpWriteFile, dest: envLayerPath, mode: envLayerMode, content: files[render.ProfileEnv], reason: "the env layer for login shells"},
		{op: OpMergeEnv, dest: "/etc/environment", mode: configFileMode, content: files[render.EnvBlock], reason: "the env layer for non-login shells"},
	}
}

// envFormat is the block format of a file merge_env writes.
func envFormat(dest string) envfile.Format {
	if dest == ZshenvPath {
		return envfile.Zshenv
	}
	return envfile.Environment
}

// platformRules is the allowlist's part that depends on the env layer.
func platformRules() []Rule {
	if zshenvLayer {
		return append(slices.Clip(rootRules), zshenvRule)
	}
	return rootRules
}
