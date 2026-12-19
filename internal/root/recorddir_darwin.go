//go:build darwin

package root

// RecordDir holds root's record and lock file: macOS keeps system state in
// /var/db, and a stock macOS may have no /var/lib (decision 13). Root makes
// this directory itself when it is missing, never its parent. /var is
// /private/var through the root-owned alias in platformAliases.
const RecordDir = "/var/db/supply-chain-hardening"

// RootHome is root's canonical home directory on macOS for sudo-coverage
// configs (/var -> /private/var via platformAliases).
const RootHome = "/var/root"

// zshenvLayerDefault: on macOS the env layer is sch's block in /etc/zshenv
// (decision 33). No macOS shell reads /etc/profile.d or /etc/environment, and
// a stock Mac has neither (MEASURED on macos-15.8.3); every zsh reads
// /etc/zshenv first, login or not, and bash and sh never do (MEASURED on
// macos-15.8.2, zsh 5.9, probe run 48672760582). DECISION FOR ERIC: v2's
// harden.sh keeps the macOS env layer in an env file the caller sources (and
// in $GITHUB_ENV), and writes no shell file.
const zshenvLayerDefault = true

// PipConfigDir is the platform default for system pip.conf.
const PipConfigDir = "/Library/Application Support/pip"

// Only macOS still uses the caller version when no system version is known.
const useCallerComposerVersion = true
