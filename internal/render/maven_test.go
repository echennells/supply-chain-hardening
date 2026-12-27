package render

import (
	"encoding/xml"
	"testing"
	"time"

	"github.com/echennells/supply-chain-hardening/internal/selfcheck"
)

// Maven's settings.xml leaves the https repositories of a project alone and
// refuses those over http. v2's mirrorOf * sent every repository to Central.
func TestMavenKeepsTheRepositoriesOfAProject(t *testing.T) {
	files, err := Render(Defaults(), Facts{Now: time.Unix(1796301296, 0)})
	if err != nil {
		t.Fatal(err)
	}
	type repository struct {
		ID        string `xml:"id"`
		URL       string `xml:"url"`
		Checksum  string `xml:"releases>checksumPolicy"`
		Snapshots string `xml:"snapshots>enabled"`
	}
	var got struct {
		Mirrors []struct {
			Of      string `xml:"mirrorOf"`
			URL     string `xml:"url"`
			Blocked string `xml:"blocked"`
		} `xml:"mirrors>mirror"`
		Repositories []repository `xml:"profiles>profile>repositories>repository"`
		Plugins      []repository `xml:"profiles>profile>pluginRepositories>pluginRepository"`
	}
	if err := xml.Unmarshal([]byte(fileOf(t, files, UserPrefix+string(selfcheck.Maven))), &got); err != nil {
		t.Fatal(err)
	}
	const central = "https://repo.maven.apache.org/maven2"
	if len(got.Mirrors) != 1 || got.Mirrors[0].Of != "external:http:*" || got.Mirrors[0].Blocked != "true" || got.Mirrors[0].URL != "http://0.0.0.0/" {
		t.Errorf("mirrors %+v", got.Mirrors)
	}
	for name, list := range map[string][]repository{"repositories": got.Repositories, "pluginRepositories": got.Plugins} {
		if len(list) != 1 || list[0] != (repository{"central", central, "fail", "false"}) {
			t.Errorf("%s %+v", name, list)
		}
	}
}
