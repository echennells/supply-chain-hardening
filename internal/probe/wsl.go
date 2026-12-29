package probe

import (
	"bytes"
	"fmt"
	filepath "path"
	"slices"
	"strings"

	"github.com/echennells/supply-chain-hardening/internal/trust"
)

// WSL puts the folders of Windows at the end of PATH, so a shell in Linux can
// start the npm of Windows, which reads the settings of Windows.

// HeadOfScript is how much of a file CopyOfWindows needs.
const HeadOfScript = 8 << 10

// CopyOfWindows reports whether the file f, which a shell found, runs in
// Windows: a program of Windows, or a script on one of its drives that starts
// one. MEASURED with Node 26.15.1 and npm 11.21.3: Node's own npm and npx start
// the node.exe beside them. Of what npm installs there, bun 1.5.0 and pnpm
// 12.31.0 start a bun.exe and a pnpm.exe, which read the settings of Windows.
// Yarn 1.22.22 and pnpm 11.29.1 start the node of Linux and then read the
// settings of Linux, so they are none.
func CopyOfWindows(r *trust.Resolver, f trust.Peeked) bool {
	if len(r.WindowsDrives()) == 0 {
		return false
	}
	if bytes.HasPrefix(f.Head, []byte("MZ")) {
		return true
	}
	return r.WindowsDrive(f.Path) && bytes.HasPrefix(f.Head, []byte("#!")) &&
		slices.ContainsFunc(strings.Split(string(f.Head), "\n"), func(line string) bool {
			return !strings.HasPrefix(strings.TrimSpace(line), "#") && strings.Contains(strings.ToLower(line), ".exe")
		})
}

// firstOnPath is the program that a shell starts for name, "" for none. Like
// onPath it judges nobody's rights, so it is for the user's side only.
func firstOnPath(r *trust.Resolver, name, path string) (string, trust.Peeked) {
	for _, d := range absPathEntries(path) {
		p := filepath.Join(d, name)
		if f, err := r.Peek(p, HeadOfScript); err == nil && f.Exec {
			return p, f
		}
	}
	return "", trust.Peeked{}
}

// copiesOfWindows names the tools for which a shell here starts a program of
// Windows.
func copiesOfWindows(r *trust.Resolver, path string) []string {
	if len(r.WindowsDrives()) == 0 {
		return nil
	}
	var out []string
	for _, name := range []string{"npm", "pnpm", "yarn", "bun", "deno", "python3", "pip", "pip3", "uv", "poetry", "bundle", "cargo", "go", "composer", "mvn", "gradle", "dotnet"} {
		if p, f := firstOnPath(r, name, path); p != "" && CopyOfWindows(r, f) {
			out = append(out, fmt.Sprintf("%s here is the one of Windows, %s. It reads the settings of Windows, so what sch writes here does not reach it. Only the sch of Windows, run in Windows, can protect it. Or install %s in this distribution", name, trust.Quote(p), name))
		}
	}
	return out
}
