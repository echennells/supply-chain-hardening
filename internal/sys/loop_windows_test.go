package sys

import (
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

func TestLoop(t *testing.T) {
	make := map[string]func(string) (*windows.SECURITY_DESCRIPTOR, error){"library": windows.SecurityDescriptorFromString, "own": fromText}[os.Getenv("WHOSE")]
	if make == nil {
		t.Skip()
	}
	keep := [512]*windows.SECURITY_DESCRIPTOR{}
	for i := range 2_000_000 {
		sd, err := make("D:")
		if err != nil {
			t.Fatal(err)
		}
		keep[i%len(keep)] = sd
	}
	t.Log("2,000,000 calls ended well")
}
