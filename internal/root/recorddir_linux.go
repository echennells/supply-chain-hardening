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

// EnvLayerSupported: Linux shells read /etc/profile.d and pam_env reads
// /etc/environment, so the env layer is on by default (recorddir_darwin.go).
const EnvLayerSupported = true
