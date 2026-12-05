//go:build linux || darwin

package trust

// ACLPermitsWrite exposes the ACL parser to the external tests.
var ACLPermitsWrite = aclPermitsWrite

// ACLEntries exposes the ACL header parser (HasACL on macOS).
var ACLEntries = aclEntries

// FreadlinkSupported exposes the macOS release check.
var FreadlinkSupported = freadlinkSupported
