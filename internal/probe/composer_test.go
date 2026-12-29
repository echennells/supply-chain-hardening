//go:build linux || darwin || windows

package probe

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	filepath "path"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/policy"
	"github.com/echennells/supply-chain-hardening/internal/testfs"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

func TestComposerNeverStarted(t *testing.T) {
	tr := testfs.New(t)
	tr.Dirs("/home/u", "/usr/bin")
	marker := filepath.Join(t.TempDir(), "started")
	tr.File("/usr/bin/composer", "#!/bin/sh\necho started > "+marker+"\necho 'Composer version 2.11.4'\n", 0, 0, 0755)
	tr.File("/usr/bin/bundle", "#!/bin/sh\necho 'Bundler version 4.0.13'\n", 0, 0, 0755)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	res := runWith(r, trust.User(testfs.UID), "/home/u", "/", testfs.UID, nil, &sysDirs{binDirs: []string{"/usr/bin"}})
	if res.BundlerVersion == nil {
		t.Fatal("the control query did not run")
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) || res.ComposerVersion != nil {
		t.Error("discovery started an unknown Composer or accepted its version output")
	}
}

func TestComposerArchiveSelection(t *testing.T) {
	const bin = "#!/usr/bin/env php\nfixture\n"
	tr := testfs.New(t)
	tr.Dirs("/usr/bin", "/opt/bin", "/home/u")
	tr.File("/usr/bin/composer", bin, 0, 0, 0755)
	tr.File("/opt/bin/composer", bin+"extra", 0, 0, 0755)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	sum := sha256.Sum256([]byte(bin))
	key := hex.EncodeToString(sum[:])
	catalog := ComposerCatalog{key: "2.11.4"}
	identify := func(path string) *policy.Version {
		v, _ := catalog.Identify(r, trust.User(testfs.UID), path)
		return v.Version
	}
	if v := identify("/usr/bin/composer"); v == nil || v.String() != "2.11.4" {
		t.Fatal("missed control archive")
	}
	if identify("/opt/bin/composer") != nil {
		t.Fatal("accepted appended contents")
	}
	tr.Link("/opt/alias", "/usr/bin/composer", 0, 0)
	if identify("/opt/alias") == nil {
		t.Fatal("trusted alias failed")
	}
	tr.File("/opt/other", bin, testfs.Nobody, testfs.OtherGID, 0755)
	tr.File("/opt/data", bin, 0, 0, 0644)
	for _, path := range []string{"/opt/data", "/opt/other", "/opt/bin", "/opt/missing"} {
		if identify(path) != nil {
			t.Errorf("accepted %s", path)
		}
	}

}

func TestComposerFirstCopy(t *testing.T) {
	// Only the second file is recognized. With an earlier candidate,
	// discovery must not attribute the second copy's features to the first.
	tr := testfs.New(t)
	tr.Dirs("/home/u", "/opt/first", "/opt/other", "/opt/first/sub", "/usr/bin")
	const archive = "#!/usr/bin/env php\nregistered\n"
	sum := sha256.Sum256([]byte(archive))
	key := hex.EncodeToString(sum[:])
	composerBuilds[key] = "2.11.4"
	defer delete(composerBuilds, key)
	tr.File("/usr/bin/composer", archive, 0, 0, 0755)
	tr.File("/opt/first/composer", "#!/bin/sh\nexit 77\n", 0, 0, 0755)
	tr.File("/opt/other/composer", archive, testfs.Nobody, testfs.OtherGID, 0755)
	r, err := trust.Open(tr.Root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for _, tc := range []struct {
		path                     string
		known, unknown, withheld bool
	}{
		{"/usr/bin", true, false, false}, {"/opt/first:/usr/bin", false, true, false}, {"/opt/first/sub/..:/usr/bin", false, false, true}, {"/opt/other:/usr/bin", false, false, true},
	} {
		res := runWith(r, trust.User(testfs.UID), "/home/u", "/", testfs.UID, map[string]string{"PATH": tc.path}, &sysDirs{binDirs: []string{"/usr/bin"}})
		if (res.ComposerVersion != nil) != tc.known || res.ComposerUnknown != tc.unknown || res.DiscoveryWithheld != tc.withheld {
			t.Errorf("%s version=%v unknown=%v withheld=%v", tc.path, res.ComposerVersion, res.ComposerUnknown, res.DiscoveryWithheld)
		}
	}
}
