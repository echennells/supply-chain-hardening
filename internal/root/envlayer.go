package root

import (
	"fmt"
	"runtime"
	"slices"
	"strings"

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

// MaxZshenvBytes is the largest /etc/zshenv root takes (maxConfigFile); a
// larger one is a host file it does not take (decision 36). sch verify reads
// it as far (ZSH2-3), so it does not call a block root wrote a gap.
const MaxZshenvBytes = maxConfigFile

// EnvLayerWayOut ends every refusal of the env layer in /etc/zshenv
// (decision 36) where no variable needs the env layer; envLayerWayOut names
// the rest of what has to be turned off with it (ZSH2-5).
const EnvLayerWayOut = "pass --env-layer=false to apply without the env layer"

// envLayerWayOut is EnvLayerWayOut for o: with an env-only variable on
// (--agent-host, --python-safe-path, --uv-exclude-newer-env), --env-layer=false
// alone is refused in turn (POL1-7), so the way out turns those off too.
func envLayerWayOut(o Options) string {
	flags := []string{"--env-layer=false"}
	for _, v := range o.EnvOnlyVars() {
		switch v {
		case "PYTHONSAFEPATH":
			flags = append(flags, "--python-safe-path=false")
		case "UV_EXCLUDE_NEWER":
			flags = append(flags, "--uv-exclude-newer-env=false")
		}
	}
	if len(flags) == 1 {
		return EnvLayerWayOut
	}
	return "pass " + strings.Join(flags, " ") + " to apply without the env layer (" + strings.Join(o.EnvOnlyVars(), " and ") + " would be exported only by it)"
}

// zshenvRefusal is the result of a merge_env step that does not go ahead.
// For /etc/environment (Linux) it is the refusal, as before. For /etc/zshenv
// every refusal names the way out (envLayerWayOut); and a host file root does
// not take as it is (host: its kind, its size, what envfile refuses in it, a
// .zwc beside it, an ACL or a mode keptModeAndGroup refuses) is, for the
// default env layer (EnvLayerDefault), left alone: kept, saying why, and the
// rest of the run goes on without the env layer (decision 36). An error of
// reading or writing it is a refusal either way (ZSH2-6). earlier is what a
// block an earlier apply wrote leaves in force (zshenvEarlier, for host or
// not), or "". A dry run says what an apply would do (ZSH2-5).
func zshenvRefusal(s step, o Options, dry bool, earlier, why string, host bool) report.Result {
	if s.dest != ZshenvPath {
		return refused(s, why)
	}
	if host && o.EnvLayerDefault {
		left, wayOut := "was not written", "to go without it, apply with --env-layer=false"
		if dry {
			left = "would not be written"
		}
		detail := why + "; " + ZshenvNotTaken + ", so the env layer " + left + " (decision 36): to have it, change what is said here and apply again; " + wayOut
		if earlier != "" {
			// ZSH2-4: --env-layer=false would not take the old block out.
			detail = why + "; " + ZshenvNotTaken + ", so the env layer " + left + " (decision 36); " + earlier + ": to have this apply's values, change what is said here and apply again"
		}
		return report.Result{Op: string(s.op), Dest: s.dest, Outcome: report.Kept, Reason: s.reason, Detail: detail}
	}
	if host {
		why += "; " + ZshenvNotTaken
	}
	if earlier != "" {
		// ZFU1-3: an error of reading or writing the file leaves the block
		// an earlier apply wrote as it is, as a host change does.
		why += "; " + earlier
	}
	return refused(s, why+"; "+envLayerWayOut(o))
}

// zshenvEarlier says what is in force of the block an earlier apply wrote in
// /etc/zshenv (its record names the file) when this run does not write it:
// host, root does not take the file as it is, so the host changed it since
// (ZSH2-4); otherwise reading, copying or writing it failed (ZFU1-3), and
// --env-layer=false, which the refusal names, does not take that block out
// either. existing is the file when root read it as a regular file (nil
// otherwise): a block still intact in it is in force as ZshenvBlockInForce
// says, for a zsh that reads the file and not a /etc/zshenv.zwc beside it
// (zwc). "" when the record does not name the file.
func zshenvEarlier(rec *Record, existing []byte, zwc, host bool) string {
	if _, ok := rec.Files[ZshenvPath]; !ok {
		return ""
	}
	keep, kept := "; sch does not update it, nor take it out with --env-layer=false, while the file is so", "the change kept is still in force"
	if !host {
		keep, kept = "; this apply did not update it, and --env-layer=false does not take it out", "is still in it stays in force"
	}
	if existing != nil && envfile.Zshenv.Intact(existing) {
		return ZshenvBlockInForce(envfile.Zshenv.AboveIntact(existing), zwc) + keep
	}
	return "an earlier apply wrote sch's block in it (root's record names the file): what of that block " + kept + ", with that apply's values" + keep
}

// ZshenvBlockInForce says, for root and sch verify, where sch's block from
// an earlier apply, still intact in /etc/zshenv, is in force (ZSH2-4): for
// every zsh that reads the file and, where a /etc/zshenv.zwc is beside it
// (zwc), not that; and, where above lines of the host's stand above it,
// only for a zsh those lines let through to it (ZFU1-2: a return among them
// keeps every zsh from the block).
func ZshenvBlockInForce(above int, zwc bool) string {
	reads := "reads the file"
	if zwc {
		reads += " and not /etc/zshenv.zwc"
	}
	if above > 0 {
		return fmt.Sprintf("sch's block from an earlier apply is still in it, with that apply's values, below %d line(s) of the host's that zsh runs first: it is in force only for a zsh that %s and that those lines let through to it (a return, an exit, an open quote or a line ending in a backslash among them keeps zsh from the block)", above, reads)
	}
	return "sch's block from an earlier apply is still in it, with that apply's values, and in force for every zsh that " + reads
}

// zshenvUnchecked is a preview's result for a /etc/zshenv the account it runs
// as may not read (ZSH2-1): only root can check it, so the preview says what
// root's apply does in each case instead of calling it refused, which the
// default apply never is for this (it writes the block, or leaves the file
// alone as decision 36 says).
func zshenvUnchecked(s step, o Options, why string) report.Result {
	then := "if it does not, it leaves the file as it is and goes on without the env layer (decision 36)"
	if !o.EnvLayerDefault {
		then = "if it does not, it refuses; " + envLayerWayOut(o)
	}
	return report.Result{Op: string(s.op), Dest: s.dest, Outcome: report.Unchecked, Reason: s.reason,
		Detail: why + "; this account may not read it, so only root can check it: sch apply writes the env layer into it if root takes it as it is, and " + then}
}

// ZshenvOwnerGroupOnly is in the result of a merge_env step that writes, or
// finds already there, the block in a /etc/zshenv whose kept mode lets
// other accounts not read it; sch apply's note then says so (ZFU1-6).
const ZshenvOwnerGroupOnly = "so only its owner and group read it"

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
	rules := slices.Clip(rootRules)
	if runtime.GOOS == "linux" {
		rules = append(rules, Rule{Path: RootHome + "/.composer", Ops: mkdir})
	}
	if PipConfigDir != "/etc" {
		// Keep the legacy path for removing installations made before
		// the macOS system directory was corrected.
		rules = append(rules, Rule{Path: PipConfigDir, Ops: mkdir}, Rule{Path: PipConfigDir + "/pip.conf", Ops: write})
	}
	if zshenvLayer {
		return append(rules, zshenvRule)
	}
	return rules
}
