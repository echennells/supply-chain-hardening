package root

import "io/fs"

// Every mode and owner root gives what it writes. These are constants: no
// option, fact or input reaches them. FuzzRootInput and FuzzRootOptions check
// each mode, uid and gid root sets against a table written in the test (F1 in
// the second review).
const (
	rootUID = 0
	rootGID = 0

	envLayerMode   fs.FileMode = 0o644
	configFileMode fs.FileMode = 0o644
	secretFileMode fs.FileMode = 0o600
	configDirMode  fs.FileMode = 0o755
	wrapperMode    fs.FileMode = 0o755
	recordMode     fs.FileMode = 0o644
	recordDirMode  fs.FileMode = 0o755
	lockMode       fs.FileMode = 0o600
)
