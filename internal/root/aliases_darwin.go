//go:build darwin

package root

// platformAliases: macOS's root-owned links from / into /private.
var platformAliases = map[string]string{
	"/etc": "/private/etc",
	"/var": "/private/var",
	"/tmp": "/private/tmp",
}
