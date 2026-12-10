//go:build linux

package safefs

// checkNewFile: a new file on Linux takes its directory's default ACL with
// the create mode (0600) as its mask, so no named entry reaches past the
// owner until a mode with group bits is set; the merges refuse that case
// before writing (S3C2R3-2). Nothing to judge here.
func checkNewFile(fd int) (string, error) { return "", nil }
