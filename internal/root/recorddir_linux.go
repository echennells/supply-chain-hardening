//go:build linux

package root

// RecordDir holds root's record and lock file. Root makes this directory
// itself when it is missing, never its parent (decision 13).
const RecordDir = "/var/lib/supply-chain-hardening"
