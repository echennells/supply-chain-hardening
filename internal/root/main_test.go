//go:build linux || darwin

package root

import (
	"os"
	"testing"
)

// The tests of this package run Linux's env layer plan (the profile.d script
// and /etc/environment) on both platforms, as they did before decision 33;
// the tests of macOS's plan (zshenv_test.go) set zshenvLayer themselves, and
// run on both platforms too.
func TestMain(m *testing.M) {
	zshenvLayer = false
	os.Exit(m.Run())
}
