//go:build linux || darwin || windows

package verify

// Decision 60: each covered tool's environment variables, as round
// 2E-zshenv-followup2-7 read them in its source at the stated versions (its
// own code, and the libraries it bundles for config, paths and caches),
// with what verify does about each. A reviewer checks this finite list
// against the source instead of hunting for names. It is a reading, not a
// proof that no name is missing: review 7 found three it lacked (ZFU2g-8),
// added in round 8. TestD60_InventoryAgrees checks that each class agrees
// with the code (codeswitch.go, envfamily.go, envlocation.go, envselect.go
// and the redirect row's lists in verify.go), entry by entry, and that
// every name the code acts on is in the inventory of the tool it acts for.
// Decision 63.1's vouched list is what will bound the session's names
// without relying on this list being complete.
//
// A tool that reads a whole family by its name rule (npm_config_<key>,
// CARGO_<KEY>, ...) has one entry for the rule; a family name the source
// also reads on its own has an entry of its own. Names a tool reads only on
// Windows are irrelevant here: verify runs on Linux and macOS. Decision 64:
// no class leaves silent a name that can change what runs or what is
// installed; the former "known limit" class is gone.

// invClass is what verify does about a variable a tool reads.
type invClass int

const (
	// invAllow: in the tool's family and on its reviewed list (decision
	// 59): the source shows it cannot change release age, install scripts,
	// the registry, where settings or code are read from, or what runs.
	invAllow invClass = iota + 1
	// invSwitch: a known gate switch. Its rows are GAP while it is set
	// (decisions 55, 58).
	invSwitch
	// invRedirect: it picks a file or directory the tool reads settings,
	// code or package metadata from. GAP unless verify follows it exactly
	// (decisions 59, 60).
	invRedirect
	// invHook: a runtime hook, a code or package location, a trust or
	// proxy setting, or another name that can change what runs or what is
	// trusted, not measured to turn a gate off: WEAK, named on the redirect
	// row (decisions 57, 61, 64); some only where the value is not the
	// tool's own default, or where the redirect row judges the value.
	invHook
	// invSelector: a version manager's selector: WEAK, named on the
	// version-manager row while the tool verify found is that manager's
	// shim (decision 64, envselect.go).
	invSelector
	// invFamily: in the tool's family and not on the reviewed list: WEAK,
	// named on the unreviewed-variables row (decision 59).
	invFamily
	// invIrrelevant: it cannot change what is installed or run, or a gate
	// verify reports; why says why. Never in a covered family (a family name
	// not on the list is named).
	invIrrelevant
	// invFollowed: verify reads it as the tool does (HOME, PATH, a clean
	// XDG_CONFIG_HOME), so the rows describe what it picks.
	invFollowed
	// invFileRef: not a name the tool reads by itself but a ${NAME} (or
	// %NAME%, or env:) reference a settings or project file makes, or the
	// whole environment passed on to a child. What can change is that
	// file's key: HOME files are decision 63.2, project files 63.3, both
	// planned rounds after this one.
	invFileRef
)

// invEntry is one variable a tool reads.
type invEntry struct {
	name  string   // as the tool spells it; <...> marks the varying part of a name rule
	class invClass // what verify does about it
	val   string   // the value the test sets ("": a path, a relative path, 0 and 1)
	ver   string   // the versions that read it ("": every version of the list)
	src   string   // where the source reads it
	why   string   // what it does, and why the class
}

// toolInventory is one tool's list.
type toolInventory struct {
	tool     string // the tool
	versions string // the versions read
	entries  []invEntry
}
