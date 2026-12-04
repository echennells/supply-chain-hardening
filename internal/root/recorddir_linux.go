//go:build linux

package root

// RecordDir holds root's record and lock file. Root makes this directory
// itself when it is missing, never its parent (decision 13).
const RecordDir = "/var/lib/supply-chain-hardening"

// RootHome is root's canonical home directory on Linux for sudo-coverage
// configs (yarn, cargo cooldown, composer). On ostree hosts /root aliases to
// /var/roothome (aliases_linux.go).
const RootHome = "/root"
