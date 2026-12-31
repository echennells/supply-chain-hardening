package root

import (
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/testfs"
)

// The variables of the env layer, for the comparison with the Action
// (docs/v3/action-and-host.md): the other half of cmd/sch's TestHostSettingsList.
func TestHostSettingsList(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the list is the one of Linux")
	}
	layer := renderEnvLayer(Options{ReleaseAgeHours: 48, Configs: true, EnvLayer: true, NpmVersions: []string{"12.2.3"}},
		Facts{Now: time.Unix(1796301296, 0)})
	testfs.SameSettings(t, filepath.Join("..", "..", "tests", "ci", "host-settings", "env.txt"), map[string]string{"env": string(layer)})
}
