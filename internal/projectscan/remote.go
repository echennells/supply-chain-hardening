//go:build linux || darwin

package projectscan

import (
	"context"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/trust"
)

var hostName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*$`)
var gitPath = regexp.MustCompile(`^/[a-zA-Z0-9._~/-]+$`)

// Only the caller may nominate a trusted server. Never take a URL from the
// scanned tree. Restrict this standalone CLI to HTTPS on port 443.
func remoteURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 2048 || u.Scheme != "https" || u.User != nil || !hostName.MatchString(u.Host) || !gitPath.MatchString(u.Path) || raw != "https://"+u.Host+u.Path {
		return false
	}
	if !strings.Contains(u.Host, ".") || net.ParseIP(u.Host) != nil || strings.HasSuffix(strings.ToLower(u.Host), ".localhost") {
		return false
	}
	for _, part := range strings.Split(strings.TrimPrefix(u.Path, "/"), "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func clone(ctx context.Context, bin, tmp, endpoint, key string, all bool) bool {
	mode := "--single-branch"
	if all {
		mode = "--no-single-branch"
	}
	cmd := exec.CommandContext(ctx, bin, "--no-pager",
		"-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never",
		"-c", "protocol.http.allow=always", "-c", "http.followRedirects=false",
		"-c", "credential.helper=", "-c", "fetch.fsckObjects=true",
		"-c", "fetch.unpackLimit=1", "-c", "gc.auto=0", "-c", "maintenance.auto=false",
		"clone", "--quiet", "--template=", "--bare", "--depth=1", mode,
		"--no-tags", "--no-local", "--", endpoint, path.Join(tmp, "objects.git"))
	cmd.Dir = "/"
	cmd.Env = []string{"HOME=" + tmp, "XDG_CONFIG_HOME=" + tmp, "LC_ALL=C", "PATH=/usr/bin:/bin",
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_TERMINAL_PROMPT=0",
		"GIT_ALLOW_PROTOCOL=http", "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.extraHeader", "GIT_CONFIG_VALUE_0=X-Sch-Session: " + key, "GIT_ASKPASS=/usr/bin/false", "GIT_NO_LAZY_FETCH=1"}
	// Ensure that a timeout also stops the Git transport and indexer.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return killFetch(cmd) }
	// Do not echo remote-controlled diagnostics or terminal escape sequences.
	cmd.WaitDelay = time.Second
	return cmd.Run() == nil
}

func (s *scanner) remote(opt Options) {
	s.ref = "remote"
	if opt.Baseline != "" || !remoteURL(opt.Remote) {
		s.unread(".", "Use an explicitly trusted, public HTTPS Git URL without credentials, query, port or baseline.")
		return
	}
	resolver, err := trust.System()
	if err != nil {
		s.unread(".", "Cannot establish trust in Git.")
		return
	}
	defer resolver.Close()
	bin, err := resolver.ResolveExec("/usr/bin/git", trust.Root())
	if err != nil {
		s.unread(".", "Trusted system Git unavailable.")
		return
	}
	tmp, err := os.MkdirTemp("/tmp", "sch-tips-")
	if err != nil {
		s.unread(".", "Cannot create private temporary storage.")
		return
	}
	defer s.cleanupRemote(tmp)
	if !fetchTips(s.ctx, bin, tmp, opt) {
		s.unread(".", "Cannot fetch Git tips. Check authorization, the canonical HTTPS endpoint, Git support and the 64 MiB transfer limit.")
		return
	}
	s.readRefs(gitReader{s.ctx, bin, path.Join(tmp, "objects.git")})
}

func killFetch(cmd *exec.Cmd) error {
	return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}

func (s *scanner) cleanupRemote(tmp string) {
	if os.RemoveAll(tmp) != nil {
		s.unread(".", "Temporary Git storage cleanup failed.")
	}
}
