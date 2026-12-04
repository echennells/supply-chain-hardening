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
