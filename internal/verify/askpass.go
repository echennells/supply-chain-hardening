package verify

import (
	filepath "path"
	"regexp"
	"slices"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/probe"
	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// VS Code's git helpers, byte for byte: extensions/git/src/askpass.sh and
// askpass-empty.sh, unchanged since vscode a6272c9416 (2022-09-07), which
// the build copies to extensions/git/dist. MEASURED: VS Code 1.150.0's
// .deb and server-linux-x64 (c1c08d4b) ship these texts (askpass.sh 296
// bytes, sha256 93817f42; askpass-empty.sh 17 bytes, sha256 2233a173).
// askpass.sh runs "$VSCODE_GIT_ASKPASS_NODE" "$VSCODE_GIT_ASKPASS_MAIN"
// $VSCODE_GIT_ASKPASS_EXTRA_ARGS $*, and mktemp, cat and rm.
const (
	vscodeAskpassText      = "#!/bin/sh\nVSCODE_GIT_ASKPASS_PIPE=`mktemp`\nELECTRON_RUN_AS_NODE=\"1\" VSCODE_GIT_ASKPASS_PIPE=\"$VSCODE_GIT_ASKPASS_PIPE\" VSCODE_GIT_ASKPASS_TYPE=\"https\" \"$VSCODE_GIT_ASKPASS_NODE\" \"$VSCODE_GIT_ASKPASS_MAIN\" $VSCODE_GIT_ASKPASS_EXTRA_ARGS $*\ncat $VSCODE_GIT_ASKPASS_PIPE\nrm $VSCODE_GIT_ASKPASS_PIPE\n"
	vscodeAskpassEmptyText = "#!/bin/sh\necho ''"
)

// vscodeServerRoot matches a VS Code Server install under HOME: the
// classic layout (~/.vscode-server/bin/<commit>), and the CLI's
// (~/.vscode-server/cli/servers/Stable-<commit>/server; vscode
// cli/src/tunnels/paths.rs get_server_folder_name, SERVER_FOLDER_NAME).
// vscodeSharedRoot matches the copy Dev Containers shares between
// containers in its "vscode" volume or cache bind mount at /vscode, which it
// links ~/.vscode-server/bin/<commit> to. CHECKED: Dev Containers 0.490.0
// extension.js (install folder <data>/bin/<commit>[-<quality>][-web]
// [-legacy]; shared <volume>/<data folder without its dot>/bin/<build
// id>/<commit>..., or /vscode/bin/<build id>/<commit>... for the bind
// mount; "ln -snf <shared> <install folder>").
var (
	vscodeServerRoot = regexp.MustCompile(`^\.vscode-server(-insiders)?/(bin/[0-9a-f]{40}(-insider)?(-web)?(-legacy)?|cli/servers/(Stable|Insiders)-[0-9a-f]{40}(-web)?/server)$`)
	// The place of the helper in an installed VS Code for Windows, whose own
	// folder has another name after each update (MEASURED, 1.151.1).
	vscodeWindowsCopy = regexp.MustCompile(`/User/globalStorage/vscode\.git/askpass/[0-9a-f]{16}$`)
	vscodeSharedRoot  = regexp.MustCompile(`^/vscode(/vscode-server(-insiders)?)?/bin/(linux-x64|linux-arm64|linux-armhf|linux-alpine|alpine-arm64)/[0-9a-f]{40}(-insider)?(-web)?(-legacy)?$`)
)

// askpassHelper is a VS Code install whose git helper GIT_ASKPASS names.
type askpassHelper struct {
	root, dist string
	pol        trust.Policy
	server     bool
}

// vscodeAskpass returns the install whose own askpass.sh or
// askpass-empty.sh v is, in extensions/git/dist: a VS Code Server (under
// HOME, or Dev Containers' shared copy) or a macOS app bundle, in
// directories only the user and root can write; or, on Linux, an install
// only root can have written (the .deb, .rpm and snap). Not in a project
// directory (decision 66), and its text VS Code's. root is "" otherwise.
func (c *runCtx) vscodeAskpass(v string) askpassHelper {
	none := askpassHelper{}
	if c.opts.Resolver == nil || !absPath(v) || v != filepath.Clean(v) {
		return none
	}
	dist, base := filepath.Dir(v), filepath.Base(v)
	if base != "askpass.sh" && base != "askpass-empty.sh" {
		return none
	}
	r, ok := strings.CutSuffix(dist, "/extensions/git/dist")
	if !ok && !(goosWindows && vscodeWindowsCopy.MatchString(dist)) {
		return none
	}
	h := askpassHelper{dist: dist, pol: c.opts.Policy}
	switch rel, _ := strings.CutPrefix(r, strings.TrimSuffix(c.opts.Home, "/")+"/"); {
	case c.opts.Home != "" && vscodeServerRoot.MatchString(rel), !goosDarwin && vscodeSharedRoot.MatchString(r):
		h.root, h.server = r, true
	case goosWindows: // a copy that VS Code makes for each account, or an archive that was unpacked
		h.root = dist
	case goosDarwin && strings.HasSuffix(r, ".app/Contents/Resources/app"):
		h.root = strings.TrimSuffix(r, "/Resources/app")
	case !goosDarwin && strings.HasSuffix(r, "/resources/app"):
		h.root, h.pol = strings.TrimSuffix(r, "/resources/app"), trust.Root()
	default:
		return none
	}
	if c.projectDir(h.root) {
		return none
	}
	b, err := probe.ReadSmallFile(c.opts.Resolver, h.pol, v, 4096)
	if err != nil || string(b) != vscodeAskpassText && string(b) != vscodeAskpassEmptyText {
		return none
	}
	return h
}

// vscodeAskpassNode reports whether v is the program the session's VS Code
// helper (GIT_ASKPASS) runs: its own install's node (the server), its own
// executable (Linux: code or code-insiders beside resources/), or its
// Helper (Plugin) (macOS), a regular executable under the same rule.
func (c *runCtx) vscodeAskpassNode(v string) bool {
	h := c.vscodeAskpass(c.env["GIT_ASKPASS"])
	if h.root == "" || v != filepath.Clean(v) {
		return false
	}
	switch {
	case h.server:
		if v != h.root+"/node" && !(goosWindows && v == h.root+"/node.exe") {
			return false
		}
	case goosWindows:
		if !slices.Contains([]string{"code.exe", "code - insiders.exe"}, strings.ToLower(filepath.Base(v))) || c.projectDir(filepath.Dir(v)) {
			return false
		}
	case goosDarwin:
		rest, ok := strings.CutPrefix(v, h.root+"/Frameworks/")
		app, exe, _ := strings.Cut(rest, ".app/Contents/MacOS/")
		if !ok || !strings.HasSuffix(app, " Helper (Plugin)") || exe != app || strings.Contains(app, "/") {
			return false
		}
	default:
		if !slices.Contains([]string{h.root + "/code", h.root + "/code-insiders"}, v) {
			return false
		}
	}
	f, err := c.opts.Resolver.OpenFile(v, h.pol)
	if err != nil {
		return false
	}
	defer f.Close()
	return f.Info().IsRegular() && f.Executable()
}

// vscodeAskpassMain reports whether v is askpass-main.js beside the
// session's VS Code helper. Its mode is not judged: the .deb ships it 0664
// (MEASURED, VS Code 1.150.0), and the value names no other file.
func (c *runCtx) vscodeAskpassMain(v string) bool {
	h := c.vscodeAskpass(c.env["GIT_ASKPASS"])
	return h.root != "" && v == h.dist+"/askpass-main.js"
}

// sshAskpassNames are the ssh-askpass programs: OpenSSH's x11-ssh-askpass
// and gnome-ssh-askpass, KDE's ksshaskpass, LXQt's, ssh-askpass-fullscreen,
// seahorse's ssh-askpass, and the ssh-askpass alternative.
var sshAskpassNames = []string{"ssh-askpass", "x11-ssh-askpass", "gnome-ssh-askpass", "ksshaskpass", "lxqt-openssh-askpass", "ssh-askpass-fullscreen"}

// sshAskpass reports whether v is a root-owned ssh-askpass program: so
// named, and so named after its links.
func (c *runCtx) sshAskpass(v string) bool {
	if c.opts.Resolver == nil || !absPath(v) || v != filepath.Clean(v) || !slices.Contains(sshAskpassNames, filepath.Base(v)) {
		return false
	}
	h, err := c.opts.Resolver.OpenFile(v, trust.Root())
	if err != nil {
		return false
	}
	defer h.Close()
	return h.Info().IsRegular() && h.Executable() && slices.Contains(sshAskpassNames, filepath.Base(h.Path()))
}
