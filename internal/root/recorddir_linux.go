//go:build linux

package root

// RecordDir holds root's record and lock file. Root makes this directory
// itself when it is missing, never its parent (decision 13).
const RecordDir = "/var/lib/supply-chain-hardening"

// RootHome is root's canonical home directory on Linux for sudo-coverage
// configs (yarn, cargo cooldown, composer). On ostree hosts /root aliases to
// /var/roothome (aliases_linux.go).
//
// DECISION FOR ERIC (D6): v2 asks passwd for root's home (~root). Here it is
// fixed, so root's write set is a constant list and no file decides where
// root writes; a host whose passwd gives root another home gets these files
// at /root, which `sudo yarn` and `sudo composer` there do not read.
const RootHome = "/root"

// zshenvLayerDefault: on Linux the env layer is the profile.d script (login
// shells) and /etc/environment's block (pam_env), as v2's role writes them
// (envlayer.go).
const zshenvLayerDefault = false

// PipConfigDir is the platform default for system pip.conf.
const PipConfigDir = "/etc"

// Only macOS still uses the caller version when no system version is known.
const useCallerComposerVersion = false
