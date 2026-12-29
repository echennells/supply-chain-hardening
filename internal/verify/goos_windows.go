//go:build windows

package verify

// goosDarwin: the tools work out their default directories under
// ~/Library on macOS (decision 60, envlocation.go).
const goosDarwin = false
