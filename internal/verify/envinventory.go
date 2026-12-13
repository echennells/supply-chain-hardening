//go:build linux || darwin

package verify

// Decision 60: each covered tool's environment variables, every one its
// process reads at the stated versions (its own source, and the libraries
// it bundles for config, paths and caches), with what verify does about
// each. A reviewer checks this finite list against the source instead of
// hunting for names; TestD60_InventoryTotal checks that each class agrees
// with the code (codeswitch.go, envfamily.go, envlocation.go and the
// redirect row's lists in verify.go), and that every name the code acts on
// is here.
//
// A tool that reads a whole family by its name rule (npm_config_<key>,
// CARGO_<KEY>, ...) has one entry for the rule; a family name the source
// also reads on its own has an entry of its own. Names a tool reads only on
// Windows are irrelevant here: verify runs on Linux and macOS.

// invClass is what verify does about a variable a tool reads.
type invClass int

const (
	// invAllow: in the tool's family and on its reviewed list (decision
	// 59): the source shows it cannot change release age, install scripts,
	// the registry, where settings or code are read from, or what runs.
	invAllow invClass = iota + 1
	// invSwitch: a known gate switch. Its rows are GAP while it is set, or
	// the redirect row judges its value (decisions 55, 58).
	invSwitch
	// invRedirect: it picks a file or directory the tool reads settings,
	// code or package metadata from. GAP unless verify follows it exactly
	// (decisions 59, 60).
	invRedirect
	// invHook: a runtime hook, or another name that can change what runs or
	// what is trusted, not measured to turn a gate off: WEAK, named on the
	// redirect row whatever its value (decision 57).
	invHook
	// invFamily: in the tool's family and not on the reviewed list: WEAK,
	// named on the unreviewed-variables row (decision 59).
	invFamily
	// invIrrelevant: it cannot change what is installed or run, or a gate
	// verify reports; why says why. Never in a covered family (a family name
	// not on the list is named).
	invIrrelevant
	// invLimit: it can change what runs or what is installed, and verify
	// says nothing: a known limit, in the README's (a code or package cache
	// the common images set, such as GOPATH or GEM_HOME).
	invLimit
	// invFollowed: verify reads it as the tool does (HOME, PATH, a clean
	// XDG_CONFIG_HOME), so the rows describe what it picks.
	invFollowed
)

// invEntry is one variable a tool reads.
type invEntry struct {
	name  string   // as the tool spells it; <...> marks a family or a pattern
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
