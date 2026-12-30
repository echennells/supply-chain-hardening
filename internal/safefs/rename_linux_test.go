package safefs

import "testing"

func TestWSL1(t *testing.T) {
	for release, want := range map[string]bool{
		"4.4.0-26100-Microsoft":             true,
		"6.18.58.1-microsoft-standard-WSL2": false,
		"6.8.0-90-generic":                  false,
		"6.17.0-1008-oem":                   false,
		"5.15.0-Microsoft-custom":           false,
		"":                                  false,
	} {
		if got := wsl1(release); got != want {
			t.Errorf("%q: %v", release, got)
		}
	}
}
