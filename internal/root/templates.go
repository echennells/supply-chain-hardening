package root

import (
	"bytes"
	"fmt"
)

// The env layer root writes. Its bytes are this template, the validated
// window, and tool names, paths and versions root found and checked itself.
// In this milestone it sets nothing: the real settings come with step 3.
const envLayerPath = "/etc/profile.d/supply-chain-hardening.sh"

const envLayerHeader = `# supply-chain-hardening v3: the env layer for login shells.
# Written by sch root-apply from a template compiled into sch; do not edit.
# This milestone sets nothing yet.
`

// renderEnvLayer is the env layer's whole content.
func renderEnvLayer(o Options, f Facts) []byte {
	var b bytes.Buffer
	b.WriteString(envLayerHeader)
	fmt.Fprintf(&b, "# release window: %d hours\n", o.ReleaseAgeHours)
	for _, t := range f.Tools {
		v := t.Version
		if v == "" {
			v = "version unknown"
		}
		fmt.Fprintf(&b, "# found: %s at %s (%s)\n", t.Name, t.Path, v)
	}
	return b.Bytes()
}
