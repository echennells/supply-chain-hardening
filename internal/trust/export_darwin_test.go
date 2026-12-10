//go:build darwin

package trust

// SetOExecOK makes this process act as a macOS with (true) or without
// (false) O_EXEC (MAC1-3); helper children only.
func SetOExecOK(ok bool) { oExecOK = func() bool { return ok } }
