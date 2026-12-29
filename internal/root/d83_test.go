//go:build linux || darwin

package root

import (
	"strings"
	"testing"

	"github.com/echennells/supply-chain-hardening/internal/render"
)

// Decision 83, root's half: the option arrives, is written and recorded, and
// the variable goes only where every npm that was found has a list. npm's
// global file keeps the block.
func TestD83_RootHalf(t *testing.T) {
	const export = "\nexport NPM_CONFIG_IGNORE_SCRIPTS=true\n"
	for _, tc := range []struct {
		json             string
		blocked, exports bool
	}{
		{`{"release_age_hours":48,"configs":true,"env_layer":true}`, false, true},
		{`{"release_age_hours":48,"configs":true,"env_layer":true,"npm_versions":["12.2.3"]}`, false, false},
		{`{"release_age_hours":48,"configs":true,"env_layer":true,"npm_versions":["12.2.3","10.9.9"]}`, false, true},
		{`{"release_age_hours":48,"configs":true,"env_layer":true,"npm_versions":["12.2.3"],"keep_script_block":true}`, false, true},
		{`{"release_age_hours":48,"configs":true,"env_layer":true,"npm_versions":["12.2.3"],"block_source_builds":true}`, true, false},
	} {
		o, err := ParseOptions(strings.NewReader(tc.json))
		if err != nil {
			t.Fatal(err)
		}
		files, err := renderAll(o, Facts{Now: fixedTestNow})
		if err != nil {
			t.Fatal(err)
		}
		has := func(name, line string) bool { return strings.Contains("\n"+string(files[name]), line) }
		if has(render.EtcPipConf, "\nonly-binary = :all:\n") != tc.blocked || has(render.EtcUVToml, "\nno-build = true\n") != tc.blocked {
			t.Errorf("%s: source builds blocked, want %v", tc.json, tc.blocked)
		}
		if has(render.ProfileEnv, export) != tc.exports || !has(render.EtcNpmrc, "\nignore-scripts=true\n") {
			t.Errorf("%s: the variable is there, want %v", tc.json, tc.exports)
		}
		it, plain := intentFromOptions(o, fixedTestNow), o
		plain.BlockSourceBuilds = !o.BlockSourceBuilds
		other := intentFromOptions(plain, fixedTestNow)
		if it.BlockSourceBuilds != tc.blocked || it.SamePolicy(&other) || !it.SamePolicy(&it) {
			t.Errorf("%s: the record %+v", tc.json, it)
		}
	}
}
