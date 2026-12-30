package main

import "testing"

func TestFolderOfWSL(t *testing.T) {
	for dir, want := range map[string]string{
		`\\wsl.localhost\Ubuntu-24.04\home\ann\p`: "Ubuntu-24.04",
		`\\wsl$\Debian`:           "Debian",
		`\\WSL.LOCALHOST\Debian\`: "Debian",
		`\\wsl.localhost\`:        "",
		`\\server\share\p`:        "",
		`/C/Users/ann`:            "",
		"/home/ann":               "",
		"":                        "",
	} {
		if got := wslFolder(dir); got != want {
			t.Errorf("%s: %q, want %q", dir, got, want)
		}
	}
}
