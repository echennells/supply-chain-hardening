//go:build linux || darwin || windows

package composer

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func TestComposerSystem(t *testing.T) {
	const dir = "/usr/share/php/Composer"
	const path = dir + "/Factory.php"
	const launcher = "fixture"
	// Same launcher, different implementation, different release.
	testfs.NotOnWindows(t, "no distribution of Linux has its Composer there")
	table := ""
	for i, source := range []string{"first", "second"} {
		digest := sha256.Sum256([]byte(source))
		tree := sha256.Sum256(append([]byte("Factory.php\x00f"), digest[:]...))
		table += fmt.Sprintf("2.%d.0 split /usr/bin/php %x %x\n", i, sha256.Sum256([]byte(launcher)), tree)
	}
	for _, kind := range []string{"first", "second", "unknown", "extra", "link", "owner", "writable", "large", "launcher", "launcher-owner", "deep", "many"} {
		t.Run(kind, func(t *testing.T) {
			tr := testfs.New(t)
			tr.Dirs("/usr/bin", dir)
			tr.File(Launcher, launcher, 0, 0, 0755)
			source := "first"
			uid, mode := 0, uint32(0644)
			switch kind {
			case "unknown", "second":
				source = kind
			case "extra":
				tr.File(dir+"/extra", "", 0, 0, 0644)
			case "link":
				tr.File("/usr/share/php/other", source, 0, 0, 0644)
				tr.Link(path, "/usr/share/php/other", 0, 0)
			case "owner":
				uid = testfs.UID
			case "writable":
				mode = 0664
			case "launcher":
				tr.File(Launcher, launcher+"!", 0, 0, 0755)
			case "launcher-owner":
				tr.File(Launcher, launcher, testfs.UID, 0, 0755)
			case "large":
				source = strings.Repeat("x", 13<<20)
			case "deep":
				tr.Dirs(dir + strings.Repeat("/a", 14))
			case "many":
				for i := 0; i < 1025; i++ {
					tr.File(fmt.Sprintf("%s/f%d", dir, i), "", 0, 0, 0644)
				}
			}
			if kind != "link" {
				tr.File(path, source, uid, 0, mode)
			}
			r, err := trust.Open(tr.Root)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			result := identify(r, table)
			want := map[string]string{"first": "2.0.0", "second": "2.1.0"}[kind]
			if want == "" {
				if result.Version != nil {
					t.Fatal("recognized modified installation")
				}
				return
			}
			if result.Version == nil || result.Version.String() != want || result.Interpreter != "/usr/bin/php" || result.LegacyHome {
				t.Fatalf("unexpected build %+v", result)
			}
		})
	}
}

func TestComposerCatalog(t *testing.T) {
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(packages), "\n") {
		f := strings.Fields(line)
		if len(f) != 5 || len(f[3]) != 64 || len(f[4]) != 64 || seen[f[3]+f[4]] {
			t.Fatal("malformed or duplicate package entry")
		}
		seen[f[3]+f[4]] = true
	}
}

func TestComposerRootHomeSelection(t *testing.T) {
	for _, tc := range []struct {
		name        string
		dot, refuse bool
	}{
		{"legacy", true, false}, {"xdg", false, false}, {"no-xdg", true, false}, {"not-directory", true, false},
		{"dot", true, false}, {"both", false, false}, {"config-link", false, true}, {"dot-link", false, true}, {"untrusted", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := testfs.New(t)
			tr.Dirs("/root", "/etc", "/opt/other")
			switch tc.name {
			case "not-directory":
				tr.File("/etc/xdg", "", 0, 0, 0644)
			case "no-xdg":
			case "untrusted":
				tr.Dir("/etc/xdg", testfs.UID, testfs.UID, 0755)
			default:
				tr.Dirs("/etc/xdg")
			}
			switch tc.name {
			case "dot":
				tr.Dirs("/root/.composer")
			case "both", "legacy":
				tr.Dirs("/root/.composer", "/root/.config/composer")
			case "config-link":
				tr.Dirs("/root/.composer", "/root/.config")
				tr.Link("/root/.config/composer", "/opt/other", 0, 0)
			case "dot-link":
				tr.Link("/root/.composer", "/opt/other", 0, 0)
			}
			r, err := trust.Open(tr.Root)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			build := Build{LegacyHome: tc.name == "legacy"}
			dot, err := build.RootDotHome(r, "/root")
			if (err != nil) != tc.refuse || err == nil && dot != tc.dot {
				t.Errorf("dot=%t, err=%v", dot, err)
			}
		})
	}
}
