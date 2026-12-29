//go:build linux || darwin

package verify

import (
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// A home mounted nosuid (common for /home on a hardened host) changes
// nothing: the interpreter's name is read, and sch does not start it. Before,
// the version was "unconfirmed" there, and an old Poetry was WEAK, not GAP.
func TestPoetryOnNosuidHome(t *testing.T) {
	dir := ""
	for _, d := range []string{"/tmp", "/dev/shm"} {
		var st syscall.Statfs_t
		if err := syscall.Statfs(d, &st); err == nil && runtime.GOOS == "linux" && st.Flags&0x2 != 0 && st.Flags&0x8 == 0 { // ST_NOSUID, ST_NOEXEC
			dir = d
		}
	}
	if dir == "" {
		t.Skip("needs a mount with nosuid and without noexec, as /tmp is on Debian 13 and Fedora")
	}
	t.Setenv("TMPDIR", dir)
	old := testfs.Scratch
	testfs.Scratch = dir
	defer func() { testfs.Scratch = old }()
	const v = "/home/u/venv"
	files := map[string]string{
		v + "/bin/poetry":  "#!" + v + "/bin/python3\n" + testPoetryBody,
		v + "/bin/python3": "#!/bin/sh\n",
		v + "/pyvenv.cfg":  "include-system-site-packages = false\nversion = 3.12.3\n",
		v + "/lib/python3.12/site-packages/poetry/console/application.py":   "# installed",
		v + "/lib/python3.12/site-packages/poetry-2.3.0.dist-info/METADATA": "Name: poetry\nVersion: 2.3.0\n\n",
		testPoetryDir() + "/config.toml":                                    "[solver]\nmin-release-age = 2\n",
	}
	rep, _ := d631Run(t, d631Setup{links: map[string]string{"/usr/bin/poetry": v + "/bin/poetry"}, files: files})
	if r := zfu3Row(rep, "poetry publish-age gate"); r.Status != StatusGAP || !strings.Contains(r.Detail, "2.3.0") {
		t.Errorf("an old Poetry in a nosuid home: %+v", r)
	}
}
