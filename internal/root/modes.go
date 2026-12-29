package root

import "io/fs"

// Every mode and owner root gives what it writes. These are constants: no
// option or input reaches them. FuzzRootInput and FuzzRootOptions check each
// mode, uid and gid root sets against a table written in the test (F1 in the
// second review). One fact narrows them: a file root merges into (an npmrc,
// /etc/environment) keeps its group, but for one that may be outside the id
// map of root's user namespace, and loses any mode bit it did not have
// (keptModeAndGroup in apply.go), so a merge never widens who can read it.
const (
	rootUID = 0
	rootGID = 0

	envLayerMode   fs.FileMode = 0o644
	configFileMode fs.FileMode = 0o644
	configDirMode  fs.FileMode = 0o755
	wrapperMode    fs.FileMode = 0o755
	recordMode     fs.FileMode = 0o644
	recordDirMode  fs.FileMode = 0o755
	lockMode       fs.FileMode = 0o600
	// privateMode is root's private record's (decision 2 as amended, XR1-2):
	// the hashes in it are of files other accounts may not read.
	privateMode fs.FileMode = 0o600
	// xdgConfigDirMode is root's own ~/.config when root makes it: 0700, as
	// the XDG base directory spec asks of $XDG_CONFIG_HOME (XR1-1).
	xdgConfigDirMode fs.FileMode = 0o700
)
