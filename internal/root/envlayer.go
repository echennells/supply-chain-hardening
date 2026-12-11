package root

import (
	"slices"

	"github.com/echennells/supply-chain-hardening/internal/envfile"
	"github.com/echennells/supply-chain-hardening/internal/render"
)

// ZshenvPath is the env layer on macOS (decision 33): sch's block, first in
// the file, in the file every zsh reads before any other.
const ZshenvPath = "/etc/zshenv"

// zshenvShadow is the compiled form zsh reads in place of /etc/zshenv when it
// is not older (MEASURED on macos-15: a .zwc dated in the future is read and
// the file is not).
const zshenvShadow = "zshenv.zwc"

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
