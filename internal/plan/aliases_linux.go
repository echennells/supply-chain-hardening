//go:build linux

package plan

// platformAliases: none on Linux. A merged-/usr /bin is not an allowlisted
// directory (the allowlist names /usr/bin), so it needs no alias.
var platformAliases = map[string]string{}
