//go:build linux || darwin

package trust

// ACLPermitsWrite exposes the ACL parser to the external tests.
var ACLPermitsWrite = aclPermitsWrite

// ParseACLInherits exposes the macOS inheritance parser.
var ParseACLInherits = aclInherits

// ACLEntries exposes the ACL header parser (HasACL on macOS).
var ACLEntries = aclEntries

// The decision 31 judges and the rewrite check (MAC1-1, MAC1-2), and the
// fgetattrlist reply parser (MAC1-6): pure functions, run on Linux too.
var (
	ACLJudgeFile    = aclJudgeFile
	ACLJudgeNewFile = aclJudgeNewFile
	ACLJudgeBelow   = aclJudgeNewFileBelow
	ACLJudgeDir     = aclJudgeNewDirBelow
	ParseACLKept    = aclKept
	ReplyACL        = replyACL
)

// AttrCmnExtendedSecurity is the reply parser's own copy of the constant.
const AttrCmnExtendedSecurity = attrCmnExtendedSecurity

// FreadlinkSupported exposes the macOS release check.
var FreadlinkSupported = freadlinkSupported
