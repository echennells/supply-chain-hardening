//go:build linux || darwin

package projectscan

import (
	"testing"
)

func TestRemotePolicy(t *testing.T) {
	for _, url := range []string{"https://git.example.org/team/module.git", "https://git.example.org/a/b-c/d_e"} {
		if !remoteURL(url) {
			t.Fatal(url)
		}
	}
	for _, url := range []string{"https://user@example.org/a", "https://example.org:443/a", "http://example.org/a", "file:///tmp/fixture", "ssh://example.org/project", "https://example.org/a?key=value", "https://example.org/a#b", "https://example.org/%2f", "https://example.org/p/../a", "https://example.org//a", "https://localhost/x", "https://127.0.0.1/a", "https://example.org/\n"} {
		if remoteURL(url) {
			t.Fatalf("accepted %q", url)
		}
	}
}

func TestNearbyIndicators(t *testing.T) {
	for _, line := range []string{"# requests.get(\nsubprocess.", "https://example.invalid\nsubprocess.", "fetch(\n\n\n\n\nsubprocess."} {
		if nearbyCalls([]byte(line), "#") != 0 {
			t.Fatal("weak evidence matched")
		}
	}
	if nearbyCalls([]byte("fetch(\nsubprocess."), "#") != 2 {
		t.Fatal("nearby calls missed")
	}
}
