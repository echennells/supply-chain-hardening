package main

import (
	"os"
	"strings"
	"testing"
)

// The tests decide themselves what the session has.
func TestMain(m *testing.M) {
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		switch up := strings.ToUpper(name); {
		case up == "COMPOSER_HOME", up == "HOME", up == "GOENV", strings.HasPrefix(up, "CARGO_"), strings.HasPrefix(up, "XDG_"), strings.HasPrefix(up, "NPM_CONFIG_"), strings.HasPrefix(up, "PIP_"):
			os.Unsetenv(name)
		}
	}
	os.Exit(m.Run())
}
