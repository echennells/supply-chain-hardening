package selfcheck

// v2Settings is ucf_settings (files/user-config.sh:301-319), as bash expands it:
// every setting line any version of v2 wrote to a kind's file, as one POSIX
// extended regex that a whole line must match (grep -xE). Go's RE2 reads each
// the same way: they use only literals, bracket classes, groups, alternation,
// ?, + and escaped punctuation. TestV2PatternsAreV2s compares them with what
// v2 prints. composer-home uses composer's; Maven and NuGet have none.
var v2Settings = map[Kind]string{
	PnpmYAML:  `(ignoreScripts|minimumReleaseAgeStrict|blockExoticSubdeps|verifyStoreIntegrity|preferFrozenLockfile): (true|false)|minimumReleaseAge: [0-9]+|minimumReleaseAgeExclude:( \[\])?|onlyBuiltDependencies:|  - "?@?[A-Za-z0-9_./-]+"?`,
	PnpmRC:    `(minimum-release-age-strict|block-exotic-subdeps|verify-store-integrity|prefer-frozen-lockfile|ignore-scripts)=(true|false)|minimum-release-age=[0-9]+|(minimum-release-age-exclude|only-built-dependencies)\[\]="?@?[A-Za-z0-9_./-]+"?`,
	Yarn:      `npmMinimalAgeGate: "?[0-9]+[a-z]?"?|(enableScripts|enableTelemetry|enableImmutableInstalls|enableImmutableCache|enableHardenedMode): (true|false)|defaultSemverRangePrefix: ""|checksumBehavior: [a-z]+|(unsafeHttpWhitelist|approvedGitRepositories):( \[\])?|  - "[A-Za-z0-9*.:_-]+"`,
	Pip:       `\[(global|install)\]|disable-pip-version-check = (true|false)|uploaded-prior-to = [0-9A-Z:.+-]+|only-binary = :all:|require-hashes = true`,
	UV:        `\[pip\]|index-strategy = "[a-z-]+"|allow-insecure-host = \[\]?|  "[A-Za-z0-9*.:_-]+",|\]|exclude-newer = "[0-9A-Za-z:.+ -]+"|no-build = true|(verify|require)-hashes = true`,
	Bun:       `\[install(\.security)?\]|minimumReleaseAge = [0-9]+|(exact|ignoreScripts|lifecycleScripts|frozenLockfile|saveTextLockfile) = (true|false)|auto = "[a-z]+"|scanner = "[@A-Za-z0-9_./-]+"`,
	NpmGlobal: `(ignore-scripts|audit|save-exact|fund|update-notifier|minimum-release-age-strict|block-exotic-subdeps)=(true|false)|(min-release-age|minimum-release-age)=[0-9]+|allow-git=none|(minimum-release-age-exclude|only-built-dependencies)\[\]="?@?[A-Za-z0-9_./-]+"?`,
	Cargo:     `root = "[A-Za-z0-9._/-]+"`,
	Composer:  `\{|  "config": \{|    "(secure-http|lock|scripts-are-disabled)": true,|    "preferred-install": "dist",|    "allow-plugins": (true|false|\{\}),?(  \})?|    "audit": \{|      "abandoned": "[a-z]+",?(    \},?)?(  \})?|      "block-insecure": (true|false),|      "block-abandoned": (true|false)(    \},?)?(  \})?|    \},?|    "policy": \{|      "cooldown": \{|        "period": [0-9]+,|        "block": true|      \}|  \}|\}`,
	Bundler:   `---|BUNDLE_(FROZEN|DEPLOYMENT|DISABLE_EXEC_LOAD|DISABLE_CHECKSUM_VALIDATION): "(true|false)"|BUNDLE_COOLDOWN: "[0-9]+"`,
}
