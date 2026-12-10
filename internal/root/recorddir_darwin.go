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

// EnvLayerSupported is false on macOS: no macOS shell reads /etc/profile.d
// or /etc/environment, and a stock Mac has neither (MEASURED on
// macos-15.8.3: bash reads /etc/profile and /etc/bashrc, zsh /etc/zprofile
// and /etc/zshrc, sh is bash; a variable planted in each was unset in
// login, interactive and sudo -i shells of all three). The default apply
// writes no env layer there and an explicit --env-layer is refused
// (policy.EnvLayerOffMacOS). DECISION FOR ERIC (2D polish): v2's role refuses
// macOS for the same reason, and v2's harden.sh writes an env file there
// instead.
const EnvLayerSupported = false
