//go:build linux || darwin

package mounttab

import (
	"reflect"
	"strings"
	"testing"
)

// A mountinfo of the shapes decision 46 meets: HOME a mount of its own
// (Hatch's btrfs home), a bind below it, one whose name the kernel escapes,
// an idmapped mount, and a sibling whose name only starts like HOME's.
const sample = `22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
30 22 0:40 /@home/hatch /home/hatch rw,relatime shared:12 - btrfs /dev/vdb rw,space_cache=v2
31 30 8:1 /srv/cfg /home/hatch/.config rw,relatime shared:1 - ext4 /dev/sda1 rw
32 30 0:41 / /home/hatch/my\040dir\011x\012y\134z rw,nosuid - tmpfs my\040src rw
33 22 0:42 / /home/hatchery rw,relatime - tmpfs tmpfs rw
34 22 0:43 / /opt/idm rw,relatime,idmapped - tmpfs tmpfs rw
35 31 8:1 /srv/cfg /home/hatch/.config rw - ext4 /dev/sda1 rw
`

func TestParseMountinfo(t *testing.T) {
	ms, err := ParseMountinfo(sample)
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 7 {
		t.Fatalf("%d mounts", len(ms))
	}
	if m := ms[3]; m.ID != 32 || m.Point != "/home/hatch/my dir\tx\ny\\z" || m.Source != "my src" || m.FSType != "tmpfs" || m.Idmapped {
		t.Errorf("escaped mount: %+v", m)
	}
	if m, ok := ByID(ms, 34); !ok || !m.Idmapped || m.Point != "/opt/idm" {
		t.Errorf("idmapped mount: %+v %v", m, ok)
	}
	if m, ok := ByID(ms, 30); !ok || m.Idmapped {
		t.Errorf("mount 30: %+v %v", m, ok)
	}
	if _, ok := ByID(ms, 99); ok {
		t.Errorf("mount 99 found")
	}
	// An optional field named like the option is not an option.
	ms, err = ParseMountinfo("40 1 0:1 / /x rw shared:1 idmapped - tmpfs t rw\n")
	if err != nil || ms[0].Idmapped {
		t.Errorf("an optional field read as the idmapped option: %+v %v", ms, err)
	}
	for _, bad := range []string{
		"",
		"22 1 8:1 / / rw - ext4 /dev/sda1 rw", // no newline: cut short
		"22 1 8:1 / / rw ext4 /dev/sda1 rw\n", // no separator
		"22 1 8:1 / / - ext4 /dev/sda1 rw\n",  // too few fields
		"x 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
		"022 1 8:1 / / rw - ext4 /dev/sda1 rw\n",
		"22 1 8:1 / rel rw - ext4 /dev/sda1 rw\n",
		"22 1 8:1 / /a\\04 rw - ext4 /dev/sda1 rw\n",
		"22 1 8:1 / /a\\x41b rw - ext4 /dev/sda1 rw\n",
		"22 1 8:1 / /a\\400 rw - ext4 /dev/sda1 rw\n",
		"22 1 8:1 / /a rw - ext4 /dev\\9 rw\n",
		"22 1 8:1 / / rw - ext4 /dev/sda1 rw\n\n",
	} {
		if ms, err := ParseMountinfo(bad); err == nil {
			t.Errorf("%q read as %+v", bad, ms)
		}
	}
}

// Decision 46: what is below HOME, and what is not.
func TestBelow(t *testing.T) {
	ms, err := ParseMountinfo(sample)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/home/hatch/.config", "/home/hatch/my dir\tx\ny\\z"}
	if got := Below(ms, "/home/hatch"); !reflect.DeepEqual(got, want) {
		t.Errorf("below /home/hatch: %q; want %q", got, want)
	}
	if got := Below(ms, "/home/hatch/.config"); len(got) != 0 {
		t.Errorf("a mount at the directory itself is below it: %q", got)
	}
	if got := Below(ms, "/opt"); !reflect.DeepEqual(got, []string{"/opt/idm"}) {
		t.Errorf("below /opt: %q", got)
	}
	if got := Below(ms, "/"); len(got) != 5 || got[0] != "/home/hatch" {
		t.Errorf("below /: %q", got)
	}
	if got := Below(ms, "/srv"); len(got) != 0 {
		t.Errorf("below /srv: %q", got)
	}
	for _, d := range []string{"", "home/hatch", "/home/hatch/", "/home//hatch", "/home/hatch/."} {
		if got := Below(ms, d); got != nil {
			t.Errorf("%q is not a clean absolute path, yet: %q", d, got)
		}
	}
}

// The table of the namespace this test runs in has "/" in it.
func TestReadSeesRoot(t *testing.T) {
	ms, err := Read()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, m := range ms {
		if m.Point == "/" {
			found = true
		}
		if strings.Contains(m.Point, `\`) && strings.Contains(m.Point, `\0`) {
			t.Errorf("an escape left undecoded: %q", m.Point)
		}
	}
	if !found {
		t.Errorf("no mount at /: %+v", ms)
	}
}
