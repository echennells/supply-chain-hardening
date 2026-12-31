package sys

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Descriptors that end where a page ends, and nobody may read the next one.
func TestDescriptorAtTheEndOfAPage(t *testing.T) {
	const page = 4096
	at, err := windows.VirtualAlloc(0, 2*page, windows.MEM_RESERVE|windows.MEM_COMMIT, windows.PAGE_READWRITE)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.VirtualFree(at, 0, windows.MEM_RELEASE)
	var before uint32
	if err := windows.VirtualProtect(at+page, page, windows.PAGE_NOACCESS, &before); err != nil {
		t.Fatal(err)
	}
	for text, short := range map[string]bool{"D:NO_ACCESS_CONTROL": true, "D:": true, "O:SY": true, "O:SYD:(A;;FA;;;SY)(A;;FA;;;BA)": false} {
		sd, err := fromText(text)
		if err != nil {
			t.Fatal(err)
		}
		n := uintptr(sd.Length())
		if (n < unsafe.Sizeof(*sd)) != short {
			t.Errorf("%s has %d bytes", text, n)
		}
		edge := at + page - n
		there := *(**windows.SECURITY_DESCRIPTOR)(unsafe.Pointer(&edge))
		copy(unsafe.Slice((*byte)(unsafe.Pointer(there)), n), unsafe.Slice((*byte)(unsafe.Pointer(sd)), n))
		if got := copied(there); got.String() != sd.String() || got.String() == "" {
			t.Errorf("%s became %q, want %q", text, got, sd)
		}
	}
}

// The calls of the library that read too far are not used in sch.
func TestNoShortCopies(t *testing.T) {
	calls := regexp.MustCompile(`windows\.(SecurityDescriptorFromString|Get(Named)?SecurityInfo)\(`)
	seen := 0
	for _, dir := range []string{"../../cmd", ".."} {
		err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") || strings.Contains(filepath.ToSlash(p), "/testfs/") {
				return err
			}
			seen++
			data, err := os.ReadFile(p)
			if m := calls.Find(data); m != nil {
				t.Errorf("%s has %s", p, m)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if seen < 100 {
		t.Errorf("looked at %d files", seen)
	}
}
