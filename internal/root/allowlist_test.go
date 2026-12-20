//go:build linux || darwin

package root

import (
	"path/filepath"
	"runtime"
	"testing"
)

func TestAllowlist(t *testing.T) {
	a := DefaultAllowlist()
	if _, ok := a.Match(OpEnsureDir, RootHome+"/.composer"); ok != (runtime.GOOS == "linux") {
		t.Error("legacy Composer directory must be Linux-only")
	}
	for _, r := range a.Rules {
		if r.Dir && len(r.Names) == 0 {
			t.Errorf("%s: a directory rule with no names (any name) is not allowed", r.Path)
		}
	}
	allowed := []struct {
		op   Op
		dest string
	}{
		{OpWriteFile, "/etc/pip.conf"}, {OpWriteFile, envLayerPath}, {OpWriteFile, "/etc/uv/uv.toml"},
		{OpMergeEnv, "/etc/environment"}, {OpMergeNpmrc, "/etc/npmrc"},
		{OpMergeNpmrc, "/usr/etc/npmrc"}, {OpMergeNpmrc, "/usr/local/etc/npmrc"},
		{OpEnsureDir, "/etc/uv"}, {OpEnsureDir, "/etc/containers"}, {OpEnsureDir, "/usr/etc"}, {OpEnsureDir, "/usr/local/etc"},
		{OpEnsureDir, RootHome + "/.cargo"}, {OpEnsureDir, RootHome + "/.config"}, {OpEnsureDir, RootHome + "/.config/composer"},
		{OpWriteFile, RootHome + "/.yarnrc.yml"}, {OpWriteFile, RootHome + "/.cargo/cooldown.toml"},
		{OpWriteFile, RootHome + "/.config/composer/config.json"}, {OpWriteFile, RootHome + "/.composer/config.json"},
		{OpEnsureDir, RecordDir},
		{OpWriteFile, RecordDir + "/" + RecordName}, {OpWrap, "/usr/local/bin/npm"}, {OpWrap, "/usr/bin/pip3"},
		{OpWrap, "/usr/local/cargo/bin/cargo"},
	}
	for _, c := range allowed {
		if _, ok := a.Match(c.op, c.dest); !ok {
			t.Errorf("%s %s refused", c.op, c.dest)
		}
	}
	refused := []struct {
		op   Op
		dest string
	}{
		{OpWriteFile, "/etc/shadow"}, {OpWriteFile, "/etc/cron.daily/x"}, {OpWriteFile, "/etc/profile.d/other.sh"},
		{OpWriteFile, "/etc/./pip.conf"}, {OpWriteFile, "/etc//pip.conf"}, {OpWriteFile, "/etc/uv/../pip.conf"},
		{OpWriteFile, "/ETC/PIP.CONF"}, {OpWriteFile, "etc/pip.conf"}, {OpWrap, "/etc/pip.conf"},
		{OpWriteFile, "/usr/local/bin/npm"}, {OpWrap, "/usr/local/bin/bash"}, {OpWrap, "/usr/local/bin/sub/npm"},
		{OpWrap, "/usr/local/cargo/bin/npm"}, {OpMergeNpmrc, "/etc/pip.conf"}, {OpEnsureDir, "/etc/cron.d"},
		// H1: no helper of any name in libexec.
		{OpWriteFile, "/usr/local/libexec/supply-chain-hardening/cargo-cooldown"},
		{OpEnsureDir, "/usr/local/libexec/supply-chain-hardening"},
		{OpWriteFile, "/home/u/.npmrc"},
		{OpWriteFile, RootHome + "/.ssh/authorized_keys"},
		{OpWriteFile, RootHome + "/.bashrc"},
		{OpEnsureDir, RootHome + "/.composer/vendor"},
		{OpMergeEnv, "/etc/profile.d/supply-chain-hardening.sh"},
	}
	// Decision 13: the record lives in /var/db on macOS and /var/lib on Linux;
	// root may make that directory, never its parent, and nothing of the
	// other platform's.
	wantDir, otherDir := "/var/lib/supply-chain-hardening", "/var/db/supply-chain-hardening"
	if runtime.GOOS == "darwin" {
		wantDir, otherDir = otherDir, wantDir
	}
	if RecordDir != wantDir {
		t.Errorf("RecordDir %s; want %s on %s", RecordDir, wantDir, runtime.GOOS)
	}
	refused = append(refused, []struct {
		op   Op
		dest string
	}{
		{OpEnsureDir, filepath.Dir(RecordDir)}, {OpEnsureDir, "/var"}, {OpEnsureDir, otherDir},
		{OpWriteFile, otherDir + "/" + RecordName}, {OpWriteFile, RecordDir + "/" + LockName},
	}...)
	for _, c := range refused {
		if _, ok := a.Match(c.op, c.dest); ok {
			t.Errorf("%s %q allowed", c.op, c.dest)
		}
	}
	cases := []struct {
		lex, phys string
		ok        bool
	}{
		{"/etc", "/etc", true}, {"/etc/profile.d", "/etc/cron.daily", false}, {"/usr/local/bin", "/usr/bin", false},
	}
	if runtime.GOOS == "darwin" {
		cases = append(cases, struct {
			lex, phys string
			ok        bool
		}{"/etc/profile.d", "/private/etc/profile.d", true}, struct {
			lex, phys string
			ok        bool
		}{"/etcx", "/private/etcx", false})
	} else {
		// Decision 6: ostree's /usr/local -> /var/usrlocal.
		cases = append(cases, struct {
			lex, phys string
			ok        bool
		}{"/usr/local/bin", "/var/usrlocal/bin", true}, struct {
			lex, phys string
			ok        bool
		}{"/usr/local/bin", "/var/usrlocal/other", false}, struct {
			lex, phys string
			ok        bool
		}{"/usr/bin", "/var/usrlocal/bin", false})
	}
	for _, c := range cases {
		if got := a.Resolves(c.lex, c.phys); got != c.ok {
			t.Errorf("Resolves(%s, %s) = %v", c.lex, c.phys, got)
		}
	}
}
