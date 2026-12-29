//go:build linux || darwin

package winvars

// Open is nil: only Windows has such variables.
func Open() Store { return nil }
