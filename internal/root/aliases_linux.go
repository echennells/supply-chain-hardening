//go:build linux

package root

// platformAliases: ostree systems (Fedora Silverblue, CoreOS) link /usr/local
// to /var/usrlocal (decision 6). A merged-/usr /bin is not an allowlisted
// directory (the allowlist names /usr/bin), so it needs no alias.
var platformAliases = map[string]string{
	"/usr/local": "/var/usrlocal",
	"/root":      "/var/roothome",
}
