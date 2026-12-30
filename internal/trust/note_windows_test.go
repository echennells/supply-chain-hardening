package trust

import (
	"strings"
	"testing"
)

// cmd.exe takes \" for a quote that is part of the name.
func TestOwnerNoteOfADrive(t *testing.T) {
	for path, want := range map[string]string{"/V": `icacls "V:\."`, "/V/Users": `icacls "V:\Users"`} {
		if got := ownerNote(path, "dir", 0, 0o777); !strings.HasSuffix(got, want) {
			t.Errorf("%s: %s, want %s", path, got, want)
		}
	}
}
