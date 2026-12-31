package sources

import (
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"
)

func show(all []Place) string {
	var out []string
	for _, p := range all {
		if p.Kind == Source {
			out = append(out, fmt.Sprintf("%d %s", p.Line, p.Address))
		} else {
			out = append(out, fmt.Sprintf("%d %s", p.Line, p.Kind))
		}
	}
	return strings.Join(out, "\n")
}

func TestRead(t *testing.T) {
	for _, c := range []struct{ file, body, want string }{
		{".npmrc", "# registry=https://no.example\nregistry = https://a.example/x/\n@s:registry=\"https://b.example\"\n//b.example/:_authToken=secret\nignore-scripts=true\n", "2 https://a.example/x/\n3 https://b.example"},
		{".npmrc", "strict-ssl=false\nhttps-proxy=http://p.example\nuserconfig=./x\ncafile=x\nproxy=null\nstrict-ssl=true\n//a.example/:cafile=x\n", "1 reroute\n2 reroute\n3 other-settings\n4 reroute\n7 reroute"},
		{"pnpm-workspace.yaml", "packages: [a]\nregistries:\n  default: https://a.example/\n  '@s': \"https://b.example\"\nnamedRegistries: {w: 'https://c.example'}\nstrictSsl: false\n", "3 https://a.example/\n4 https://b.example\n5 https://c.example\n6 reroute"},
		{".yarnrc.yml", "---\nnpmRegistryServer: \"https://a.example\"\nnpmScopes:\n  s:\n    npmRegistryServer: https://b.example\n    npmAuthToken: x\nnetworkSettings:\n  \"*.x\":\n    httpsProxy: http://p\n    caFilePath: x\nenableStrictSsl: true\n", "2 https://a.example\n5 https://b.example\n9 reroute\n10 reroute"},
		{".yarnrc", "# x\nregistry \"https://a.example\"\n\"@s:registry\" \"https://b.example\"\n--install.registry \"https://c.example\"\nyarn-path \"x\"\nstrict-ssl false\n", "2 https://a.example\n3 https://b.example\n4 https://c.example\n6 reroute"},
		{"bunfig.toml", "[install]\nregistry = { url = \"https://a.example\", token = \"x\" }\ncafile = 'x'\n[install.scopes]\ns = 'https://b.example'\n\"@t\" = { token = \"x\", url = \"https://c.example\" }\n", "2 https://a.example\n3 reroute\n5 https://b.example\n6 https://c.example"},
		{".env", "SECRET=https://no.example\nexport BUN_CONFIG_REGISTRY=\"https://a.example/\" # x\nnpm_config_registry=https://b.example\n", "2 https://a.example/\n3 https://b.example"},
		{".corepack.env", "COREPACK_NPM_REGISTRY=https://a.example\n", "1 https://a.example"},
		{"uv.toml", "index-url = 'https://a.example/simple'\nfind-links = ['./x', 'https://b.example']\n[[index]]\nname = 'x'\nurl = \"\\u0068ttps://c.example/simple\"\n[pip]\nextra-index-url = [\n  'https://d.example',\n]\n", "1 https://a.example/simple\n2 ./x\n2 https://b.example\n5 https://c.example/simple\n8 https://d.example"},
		{"pyproject.toml", "[project]\nurls = {Home = 'https://no.example'}\n[tool.uv]\nindex = [{name = 'x', url = 'https://a.example'}]\n[[tool.poetry.source]]\nname = 'y'\nurl = 'https://b.example'\n", "4 https://a.example\n7 https://b.example"},
		{"requirements.txt", "--index-url https://a.example/simple\n-ihttps://b.example\n--extra-index-url='https://c.example'\n-f https://d.example # x\n# -i https://no.example\nrequests==1 # -i https://no.example\n", "1 https://a.example/simple\n2 https://b.example\n3 https://c.example\n4 https://d.example"},
		{".bundle/config", "---\nBUNDLE_MIRROR__HTTPS://RUBYGEMS__ORG/: \"https://a.example\"\nBUNDLE_SSL_VERIFY_MODE: \"0\"\nBUNDLE_PATH: x\n", "2 https://a.example\n3 reroute"},
		{"Gemfile", "source 'https://rubygems.org'\nsource(\"https://a.example\") do\n  gem 'x'\nend\ngem 'y', source: 'https://b.example'\ngem 'z', :source => \"https://c.example\"\n# source 'https://no.example'\nsource_paths 'https://no.example'\n", "1 https://rubygems.org\n2 https://a.example\n5 https://b.example\n6 https://c.example"},
		{"composer.json", "{\n\"homepage\":\"https://no.example\",\n\"repositories\":[{\"type\":\"composer\",\"url\":\"https:\\/\\/a.example\"},\n{\"type\":\"path\",\"url\":\"../x\"},{\"packagist.org\":false},\n{\"type\":\"package\",\"package\":{\"dist\":{\"url\":\"https://b.example/x.zip\"},\"source\":{\"url\":\"git@c.example:x\"}}}]}", "3 https://a.example"},
		{"composer.json", `{"repositories":[{"type":"composer","url":"b.example:8080"},{"url":"https?://c.example"},{"type":"vcs","url":"https://no.example"}],"config":{"cafile":"x","disable-tls":false}}`, "1 http://b.example:8080\n1 https?://c.example\n1 reroute"},
		{"composer.json", "{\"repositories\":{\"x\":{\"url\":\"https://a.example\",\"type\":\"composer\"},\"packagist\":false}}", "1 https://a.example"},
		{".cargo/config.toml", "[source.crates-io]\nreplace-with = 'm'\n[source.m]\nregistry = 'sparse+https://a.example/index/'\n[registries]\nr.index = 'https://b.example'\n[http]\nproxy = 'x'\n[source.v]\ndirectory = 'vendor'\n", "4 sparse+https://a.example/index/\n6 https://b.example\n8 reroute"},
		{"NuGet.Config", "\ufeff<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<configuration>\n<packageSources>\n<clear />\n<add key=\"a\" value=\"https://a.example/index.json\" />\n<!-- <add key=\"n\" value=\"https://no.example\" /> -->\n<add key=\"off\" value=\"https://no.example\" />\n</packageSources>\n<disabledPackageSources><add key=\"off\" value=\"true\" /></disabledPackageSources>\n<auditSources><add key=\"x\" value=\"https://no.example\" /></auditSources></configuration>", "5 https://a.example/index.json"},
		{"Directory.Build.props", "<Project xmlns=\"http://schemas.microsoft.com/developer/msbuild/2003\"><PropertyGroup>\n<RestoreSources>$(RestoreSources);\n https://a.example ; ./x</RestoreSources><Url>https://no.example</Url></PropertyGroup></Project>", "3 https://a.example\n3 ./x"},
		{"pom.xml", "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n<name>\xe9</name><properties><host>https://a.example</host></properties>\n<repositories>\n<repository><id>x</id>\n<url>${host}/m2</url></repository></repositories>\n<profiles><profile><pluginRepositories><pluginRepository><url>\n  https://b.example\n</url></pluginRepository></pluginRepositories></profile></profiles>\n<distributionManagement><repository><url>https://no.example</url></repository></distributionManagement></project>", "6 https://a.example/m2\n8 https://b.example"},
		{".mvn/maven.config", "-T4\n-s\n.mvn/x.xml\n", "2 other-settings"},
		{".mvn/maven.config", "-T 4 --settings=x.xml -gs y.xml\n-show-version -strict-checksums --strict-checksums -B", "1 other-settings"},
		{".mvn/maven.config", "-show-version\n-strict-checksums\n-Dsettings=x\n-Dhttps.proxyHost=x", "4 reroute"},
		{".mvn/maven.config", "-s.mvn/x.xml", "1 other-settings"},
		{".mvn/maven.config", "-settings x", "1 other-settings"},
		{".mvn/jvm.config", "-Xmx1g -Duser.home=./x\n-Djavax.net.ssl.trustStore=x", "1 other-settings\n2 reroute"},
		{".mvn/jvm.config", "-Daether.connector.https.securityMode=insecure", "1 reroute"},
		{".mvn/maven.config", "-Dmaven.wagon.http.ssl.insecure=true\n-B", "1 reroute"},
		{"gradle.properties", "a=1\nsystemProp.https.proxyHost=x\n", "2 reroute"},
		{"build.gradle", "// repositories { maven { url 'https://no.example' } }\n/* x\n*/ repositories {\n  mavenCentral()\n  maven { url \"https://a.example/m2\" }\n  maven {\n    name = 'it\\'s'\n    url = uri('https://b.example')\n  }\n}\nurl = 'https://no.example'\npublishing {\n  repositories { maven { url = 'https://no.example' } }\n}\n", "5 https://a.example/m2\n8 https://b.example"},
		{"settings.gradle.kts", "dependencyResolutionManagement {\n  repositories {\n    maven(\"https://a.example\") { content { includeGroup(\"x\") } }\n    maven { url = uri(\"https://b.example\") }\n  }\n}\n", "3 https://a.example\n4 https://b.example"},
		{"build.gradle.kts", "repositories {\n  maven(\"https://a.example/${\n    listOf(\"x\", \"${ '}' }\").joinToString(\"\") }/m2\")\n  maven(\"\"\"https://b.example\"\"\")\n  maven { url = uri(\"https://c.example\") }\n}\nconfigure<PublishingExtension> { repositories { maven(\"https://no.example\") } }", "2 https://a.example/${\n    listOf(\"x\", \"${ '}' }\").joinToString(\"\") }/m2\n4 https://b.example\n5 https://c.example"},
		{"build.gradle", "/* not for publishing */ repositories { maven { url = 'https://a.example' } }\nif (!project.hasProperty('publish')) { repositories\n{\n maven\n {\n url 'https://b.example' } } }\npublishing\n{\n repositories { maven { url 'https://no.example' } }\n}\nrepositories.maven('https://c.example')\nproject.publishing.repositories { maven('https://no.example') }\nextensions.configure<PublishingExtension>(\"publishing\") { repositories { maven('https://no.example') } }", "1 https://a.example\n6 https://b.example\n11 https://c.example"},
		{"build.gradle.kts", "repositories {\n maven { url = uri(\"libs\") }\n maven(uri(\"../repo\"))\n maven { url = uri(libs) }\n maven { url = \"${System.getProperty('user.home')}/.m2/repository\" }\n maven { url = \"${System.getProperty('x')}/m2\" }\n}", "4 $uri(libs)\n6 $\"${System.getProperty('x')}/m2\""},
		{"build.gradle", "repositories.maven { url 'https://a.example' }\nproject.repositories.maven\n{\n url 'https://b.example'\n}\npublishing.repositories.maven { url 'https://no.example' }\nextensions.configure(PublishingExtension) { repositories { maven { url 'https://no.example' } } }\nconfigure(PublishingExtension::class.java) { repositories { maven { url 'https://no.example' } } }\nn = repositories.size\nx = 'https://no.example'\nrepositories.forEach { r -> url = 'https://no.example' }", "1 https://a.example\n4 https://b.example"},
		{"Gemfile", "if ENV['X'] then source 'https://a.example' else source 'https://b.example' end\ngem 'x', source: 'https://c.example'; gem 'y', source: 'https://d.example'\ngem 'z', :source => pick('https://e.example', source: 'https://f.example')", "1 https://a.example\n1 https://b.example\n2 https://c.example\n2 https://d.example\n3 https://e.example\n3 https://f.example"},
		{"pom.xml", "<project><properties><home>1</home><home>2</home><home>3</home><home>4</home><home>https://a.example</home><b>${c}/m2</b><c>https://b.example</c><c>https://b.example</c><d>${d}</d></properties><repositories><repository><url>${home}</url></repository>\n<repository><url>${b}</url></repository>\n<repository><url>https://c.example/${home}</url></repository></repositories></project>", "1 ${}\n2 https://b.example/m2\n3 https://c.example/${}"},
		{"Directory.Build.props", "<Project><PropertyGroup><Home>https://a.example</Home><Home>1</Home><Home>2</Home><Home>3</Home><Home>4</Home><Two>https://b.example;$(Home)</Two><RestoreSources>$(Two)</RestoreSources></PropertyGroup></Project>", "1 https://b.example\n1 ${}"},
		{"Directory.Build.props", "<Project><PropertyGroup><Root>$(MSBuildThisFileDirectory)</Root><Root Condition=\"x\">$(MSBuildThisFileDirectory)../</Root><RestoreSources>$(Root)../nuget;$(Root)x</RestoreSources></PropertyGroup></Project>", "1 $(msbuildthisfiledirectory)../nuget\n1 $(msbuildthisfiledirectory)../../nuget\n1 $(msbuildthisfiledirectory)x\n1 $(msbuildthisfiledirectory)../x"},
		{".npmrc", "\ufeff[x]\nregistry=https://a.example\nca=null\ncafile=\n", "2 https://a.example"},
		{"uv.toml", "http-proxy = 'http://x'\nallow-insecure-host = ['x']\n", "1 reroute\n2 reroute"},
		{"requirements.txt", "--index-url https://pypi.org/simple --extra-index-url https://a.example/whl\n--pypi-url https://b.example\n--extra-index 'https://c.example'\n--pre --index-url \\\n  https://d.example\n# x\f--index-url https://e.example\nx==1 --hash=sha256:0 # --index-url https://no.example\n--trusted-host x\n-r other.txt -c https://no.example\n",
			"1 https://pypi.org/simple\n1 https://a.example/whl\n2 https://b.example\n3 https://c.example\n4 https://d.example\n7 https://e.example\n9 reroute"},
		{"Gemfile", "\ufeffsource 'https://a.example'\nsource(\n  'https://b.example')\nruby '>= 1'; source 'https://c.example'\ngem 'x', 'source' => 'https://d.example'\ngit_source(:x) { 'https://no.example' }\n", "1 https://a.example\n3 https://b.example\n4 https://c.example\n5 https://d.example"},
		{".bundle/config", "---\n BUNDLE_MIRROR__ALL: \"https://a.example\"\nBUNDLE_MIRROR.X: https://b.example\n", "2 https://a.example\n3 https://b.example"},
		{"nuget.config", "<configuration><PackageSources><Add Key='x' Value='https://a.example'/><add key='y' value='https://b.example'/><add key='z' value='https://no.example'/></PackageSources>\n<disabledPackageSources><add key='x' value='true'/><clear/><add key='y' value='true'/><add key='y' value='false'/><add key='z' value='true'/></disabledPackageSources></configuration>", "1 https://a.example\n1 https://b.example"},
		{"Directory.Build.props", "<Project><PropertyGroup><Feed>https://a.example;https://b.example</Feed><restoresources>$(RestoreSources);$(FEED);$(Other)</restoresources>\n<RestoreConfigFile>x</RestoreConfigFile></PropertyGroup></Project>", "1 https://a.example\n1 https://b.example\n1 $(other)\n2 other-settings"},
		{"pom.xml", "<project><properties><r>https://a.example</r><n>${xbasedirx}</n><xbasedirx>https://b.example</xbasedirx></properties>\n<profiles><profile><properties><r>https://repo.maven.apache.org/maven2</r></properties></profile></profiles><repositories><repository><url>${r}</url></repository>\n<repository><url>${n}</url></repository>\n<repository><url>ht<!-- -->tp<![CDATA[://c.exa]]>mple</url></repository></repositories></project>",
			"2 https://a.example\n2 https://repo.maven.apache.org/maven2\n3 https://b.example\n4 http://c.example"},
		{".mvn/maven.config", "-sconf/mirror\n-Bs\nx\n--sett\nx\n# -s x\n-nsu\n-ntp -fae --show-version -P s\n-Dmaven.user.settings=x", "1 other-settings\n2 other-settings\n4 other-settings\n9 other-settings"},
		{".mvn/jvm.config", "-Duser.\"home\"=x", "1 other-settings"},
		{"gradle.properties", "systemProp.https.proxy\\u0048ost = x\n", "1 reroute"},
		{"Gemfile", "source ENV['X'] || 'https://a.example'\nsource ENV.fetch(\"X\") { \"https://b.example\" }\nsource corp # source 'https://no.example'\nsource = 'https://no.example'\n=begin\nsource 'https://no.example'\n=end\nsource \"https://#{ENV[\"T\"]}@c.example/x\"\ngem 'x', source: corp\ngem 'source', '1'\n",
			"1 https://a.example\n2 https://b.example\n3 #{}\n8 https://#{ENV[\"T\"]}@c.example/x\n9 #{}"},
		{"build.gradle", "import a.repositories.B\next.docs = 'https://no.example'\nrepositories {\n  maven { url \"${nexus}/m2\" }\n  maven { url = uri(nexusUrl) }\n  maven(other)\n  maven { url 'libs' }\n  maven { url = file(\"$buildDir/x\") }\n  maven { url = uri(layout.projectDirectory.dir('x')) }\n  jcenter()\n  maven {\n    url = uri(\n      'https://a.example'\n    )\n  }\n  mavenCentral { content { x() } }\n}\nurl = other\n",
			"4 $\"${nexus}/m2\"\n5 $uri(nexusUrl)\n6 $other)\n10 https://jcenter.bintray.com/\n13 https://a.example"},
		{"package.json", "{", ""},
	} {
		got, err := Read("/p/"+c.file, []byte(c.body))
		if err != nil || show(got) != c.want {
			t.Errorf("%s %q\n%s\nwant\n%s\n%v", c.file, c.body, show(got), c.want, err)
		}
	}
	// What cannot be read is said, never passed over.
	for file, body := range map[string]string{
		"uv.toml": "a = 1\na = 2\n", "pnpm-workspace.yaml": "registry: &x https://a.example\n", ".yarnrc.yml": "- x\n", "composer.json": "{", "pom.xml": "<project><repositories>",
		".cargo/config.toml": "[x", "build.gradle": "repositories { maven { url 'x\n", ".yarnrc": "registry  'x' y\n", "nuget.config": "<?xml version=\"1.0\" encoding=\"utf-16\"?><x/>",
		"build.gradle.kts": "maven(\"${ \"x }\")\n", "requirements.txt": "-\x00i\x00", "Directory.Packages.props": "<a><restoresources>$(x)</restoresources><propertygroup><x>$(x)</x></propertygroup></a>", "bunfig.toml": "install = {\n", "pyproject.toml": "\x00",
	} {
		if got, err := Read("/p/"+file, []byte(body)); err == nil {
			t.Errorf("%s %q: %v", file, body, got)
		}
	}
	for _, c := range [][2]string{
		{".npmrc", "regis${X?}try=https://a.example\n"}, {"pnpm-workspace.yaml", "regis${X-}try: https://a.example\n"}, {"pnpm-workspace.yaml", "registries:\n  default: >-\n    https://a.example\n"},
		{".yarnrc.yml", "npmRegistryServer: |\n  https://a.example\n"}, {".yarnrc", "\"regis\\u0074ry\" \"https://a.example\"\n"},
	} {
		if got, err := Read(c[0], []byte(c[1])); err == nil {
			t.Errorf("%s %q: %v", c[0], c[1], got)
		}
	}
	if !Knows("/a/.mvn/maven.config") || Knows("/a/maven.config") || Knows("/a/config") || Knows("package.json") || SetOf("/x/nuget.config") != DotNet {
		t.Error("the wrong files are read")
	}
}

func TestKnown(t *testing.T) {
	own := NewKnown(JavaScript)
	own.Add("# https://comment.example\nregistry=https://me:pw@A.example:443/npm/\n//login.example/x/:_authToken=t\n")
	own.AddHost("host.example")
	for s, want := range map[string]Verdict{
		"https://registry.npmjs.org/":                    {},
		"https://registry.yarnpkg.com":                   {},
		"http://registry.npmjs.org/":                     {Foreign: true, Host: "registry.npmjs.org", Open: true},
		"https://a.example/npm":                          {},
		"https://a.example/npm/sub/":                     {},
		"https://user:pw@a.example/npm":                  {},
		"http://a.example/npm":                           {Foreign: true, Host: "a.example", Open: true, Beside: false},
		"https://a.example/npm-evil":                     {Foreign: true, Host: "a.example", Beside: true},
		"https://a.example/npm/../evil":                  {Foreign: true, Host: "a.example", Beside: true},
		"https://a.example.evil.example/npm":             {Foreign: true, Host: "a.example.evil.example"},
		"https://a.example@evil.example/npm":             {Foreign: true, Host: "evil.example"},
		"https://login.example/x":                        {},
		"https://host.example/any":                       {},
		"https://comment.example":                        {Foreign: true, Host: "comment.example"},
		"https://b.example:8443/t0ken?k=s":               {Foreign: true, Host: "b.example:8443"},
		"https://b.example:123456/x":                     {Foreign: true},
		"git@b.example:x/y.git":                          {Foreign: true, Host: "b.example"},
		"https:b.example/x":                              {Foreign: true},
		"https://a b.example":                            {Foreign: true},
		"https://${}@registry.npmjs.org":                 {Foreign: true, Filled: true},
		"https://${X:-evil.example?}@registry.npmjs.org": {Foreign: true, Filled: true},
		"https://${H}/x":                                 {Foreign: true, Filled: true},
		"${REGISTRY}":                                    {Foreign: true, Filled: true},
		"%FEED%":                                         {Foreign: true, Filled: true},
		"":                                               {},
		"ht\ttp://b.example":                             {Foreign: true},
		"//b.example/x":                                  {Foreign: true},
		"b.example:4873":                                 {Foreign: true},
		"${REG:-https://b.example/x}":                    {Foreign: true, Host: "b.example"},
		"${REG-https://registry.npmjs.org}":              {Foreign: true, Filled: true},
		"${X?}http://b.example":                          {Foreign: true, Filled: true},
		`https://#{ENV["T"]}@b.example/x`:                {Foreign: true, Host: "b.example"},
		"https://${U}:${T}@a.example/npm":                {},
		"https://#{'b.example/'}@a.example/npm":          {Foreign: true, Filled: true},
		"https://" + strings.Repeat("a", 300):            {Foreign: true},
		strings.Repeat("a", maxAddress+1):                {Foreign: true},
	} {
		if got := own.Judge(s); got != want {
			t.Errorf("%q: %+v, want %+v", s, got, want)
		}
	}
	net := NewKnown(DotNet)
	for s, local := range map[string]bool{
		"": true, ".": true, "./x": true, "../x y/z": true, "/srv/x": true, "file:///x": true, "~/x": true, "packages": true, "libs/a (1)": true, `C:\x`: true, "c:/x": true, "$HOME/x": true, "${HOME}/x": true,
		"${project.basedir}/repo": true, "${basedir}": true, "$(MSBuildThisFileDirectory)../x": true, "$(SolutionDir)x": true, `%USERPROFILE%\x`: true,
		"$([System.IO.Path]::GetFullPath('$(MSBuildThisFileDirectory)..\\nuget'))": true, "$([System.IO.Path]::GetDirectoryName($([MSBuild]::GetPathOfFileAbove('x'))))/y": true,
		"$([System.IO.Path]::Combine('https://h.example', 'x'))": false, "$([MSBuild]::ValueOrDefault('$(X)', 'y'))": false,
		"//h.example/x": false, `\\h\x`: false, "a://0": false, "h.example:80/x": false, "./x:y": false, "${xbasedirx}": false, "$(Feed)": false, "${project.basedir}http://h.example": false, "https?://h.example": false, "ht\ttp://h": false, "%FEED%": false, "$HOMEx": false,
	} {
		if v := net.Judge(s); v.Foreign == local {
			t.Errorf("%q: %+v", s, v)
		}
	}
	mvn := NewKnown(Maven)
	mvn.Add("<settings><!-- <mirrorOf>*</mirrorOf> --><mirrors><mirror><mirrorOf>external:http:*</mirrorOf><url>http://0.0.0.0/</url></mirror></mirrors></settings>")
	if !mvn.Judge("https://x.example").Foreign {
		t.Error("the mirror for http covers https")
	}
	mvn.Add("<mirrorOf>*,!x</mirrorOf>")
	if !mvn.Judge("https://x.example").Foreign {
		t.Error("a mirror with an exception covers everything")
	}
	mvn.Add("<mirrorOf>*</mirrorOf>")
	if mvn.Judge("https://x.example").Foreign {
		t.Error("Maven asks the person's own mirror")
	}
	if got := fmt.Sprint(ComposerLogins([]byte(`{"http-basic":{"a.example":{}},"bearer":{"b.example":"x"},"github-oauth":{"github.com":"x"}}`)), ComposerLogins([]byte("{"))); got != "[a.example b.example] []" {
		t.Error(got)
	}
}

// asJSON writes a node with every bare value as a text.
func asJSON(n *node) any {
	switch n.kind {
	case object:
		m := map[string]any{}
		for i, k := range n.keys {
			m[k] = asJSON(n.vals[i])
		}
		return m
	case seq:
		l := []any{}
		for _, v := range n.vals {
			l = append(l, asJSON(v))
		}
		return l
	}
	return n.str
}

func TestTOML(t *testing.T) {
	for doc, want := range map[string]string{
		"a = 1 # x\n\"b c\" = 'x\\y'\nd.e.f = true\nd.e.g = 2026-01-02 03:04:05Z\n":   `{"a":"1","b c":"x\\y","d":{"e":{"f":"true","g":"2026-01-02 03:04:05Z"}}}`,
		"[a.b]\nx=1\n[a]\ny=2\n[[l]]\nz=1\n[l.m]\nq=1\n[[l]]\nz=2\n":                  `{"a":{"b":{"x":"1"},"y":"2"},"l":[{"m":{"q":"1"},"z":"1"},{"z":"2"}]}`,
		"a = [ # x\n 1, # y\n [2,3],\n]\nb = {x = 1, y.z = \"#\"}\nc=[]\nd={}\n":      `{"a":["1",["2","3"]],"b":{"x":"1","y":{"z":"#"}},"c":[],"d":{}}`,
		"a = \"\"\"\nx \"y\" \\\n   z\"\"\"\"\nb = '''\n\\n'''\nc = \"\\u00e9\\t\"\n": `{"a":"x \"y\" z\"","b":"\\n","c":"é\t"}`,
		"A = 1\na = 2\n": `{"A":"1","a":"2"}`,
		"":               `{}`,
	} {
		n, err := readTOML([]byte(doc))
		if err != nil {
			t.Errorf("%q: %v", doc, err)
			continue
		}
		if got, _ := json.Marshal(asJSON(n)); string(got) != want {
			t.Errorf("%q\n%s\n%s", doc, got, want)
		}
	}
	for _, doc := range []string{"a=1\na=2\n", "[a]\n[a]\n", "a={x=1}\na.y=2\n", "a={x=1}\n[a.b]\n", "a=[1]\n[[a]]\n", "[[a]]\n[a]\n", "a.b=1\n[a]\n", "a=1 b=2\n",
		"a=\n", "a=\"x\n", "a=\"\\x41\"\n", "a={\nx=1}\n", "a={x=1,}\n", "a=[1\n", "[a\n", "=1\n", "a\n", "a='''x\n", "a=\"\\ud800\"\n", "a=\"\"\"x\"\"\"\"\"\"\n", "[a.b]\nx=1\n[a]\nb.y=1\nb.x=2\n"} {
		if n, err := readTOML([]byte(doc)); err == nil {
			t.Errorf("%q: read as %v", doc, asJSON(n))
		}
	}
	if _, err := readTOML([]byte("a=" + strings.Repeat("[", 5000))); err == nil {
		t.Error("read a file that goes deeper than any")
	}
}

// slow is whether this is a run with the race detector. It takes many times
// longer and lets go of memory that is kept for use again, so the limits for both
// are measured without it, in a step of their own in go.yml.
var slow = func() bool {
	b, _ := debug.ReadBuildInfo()
	return b != nil && slices.Contains(b.Settings, debug.BuildSetting{Key: "-race", Value: "true"})
}()

// The work grows with the size of a file, and not faster.
func TestLarge(t *testing.T) {
	const size = 512 << 10
	fill := func(head, unit string) string { return head + strings.Repeat(unit, (size-len(head))/len(unit)) }
	var many strings.Builder
	for i := 0; many.Len() < size-20; i++ {
		fmt.Fprintf(&many, "-ia://%x\n", i)
	}
	long := "<a>" + strings.Repeat("A", size/2) + "</a>"
	for name, c := range map[string][2]string{
		"options":     {"requirements.txt", fill("", "-ia\n")},
		"addresses":   {"requirements.txt", many.String()},
		"backslashes": {"requirements.txt", fill("", "a\\\n")},
		"spaces":      {"requirements.txt", fill("a", " ")},
		"settings":    {".npmrc", strings.ReplaceAll(many.String(), "-i", "registry=")},
		"one line":    {"build.gradle", fill("repositories{", "'a://',")},
		"blocks":      {"build.gradle", strings.Repeat("{", size/2) + strings.Repeat("'',", size/6)},
		"lines":       {"build.gradle", fill("", "publishing(\n")},
		"heads":       {"build.gradle", fill("publishing\n", "\n {{")},
		"blank lines": {"build.gradle", strings.Repeat(" ", size/2) + strings.Repeat("\n", size/2-1) + "x"},
		"blanks":      {"build.gradle", fill("", " \n")},
		"open lines":  {"build.gradle", fill("repositories {", "url (\n")},
		"lists": {"Directory.Build.props", "<a><propertygroup>" + func() (s string) {
			for i := range 48 {
				s += "<x>" + strings.Repeat("a;", 1020) + fmt.Sprint(i) + "</x>"
			}
			return s
		}() + "<restoresources>" + strings.Repeat("$(x);", 200) + "</restoresources></propertygroup></a>"},
		"sources":     {"Gemfile", fill("", "source a 'b' ")},
		"open quotes": {"Gemfile", fill("source ", "\"#{")},
		"quotes":      {"build.gradle.kts", fill("", "\"${")},
		"properties":  {"pom.xml", "<project><properties>" + long + "</properties><repositories><repository><url>" + strings.Repeat("${a}", size/9) + "</url></repository></repositories></project>"},
		"short ones":  {"pom.xml", "<project><properties><a>${b}${b}</a><b>${c}${c}</b><c>${a}</c></properties><repositories><repository>" + strings.Repeat("<url>${a}</url>", size/15) + "</repository></repositories></project>"},
		"values":      {"pom.xml", "<project><properties>" + strings.Repeat("<a>x</a><a>y</a><a>${b}</a><b>${a}</b>", size/40) + "</properties><repositories><repository>" + strings.Repeat("<url>${a}</url>", 300) + "</repository></repositories></project>"},
		"list":        {"Directory.Build.props", "<a><propertygroup><x>" + strings.Repeat("a://b;", 300) + "</x><restoresources>" + strings.Repeat("$(x);", size/6) + "</restoresources></propertygroup></a>"},
		"elements":    {"pom.xml", "<a>" + strings.Repeat("<b/>", size/4) + "</a>"},
		"encodings":   {"pom.xml", strings.Repeat(`<?xml version="1.0" encoding="latin1"?>`, 40) + "<a>" + strings.Repeat("\xff", 400) + "</a>"},
		"combinations": {"pom.xml", "<project><properties><a>x</a>" + func() (s string) {
			for i := range 200 {
				s += fmt.Sprintf("<a>%s%04d</a>", strings.Repeat("v", 2036), i)
			}
			return s
		}() + "</properties><repositories><repository><url>${a}${a}${a}</url></repository></repositories></project>"},
		"flow":        {"pnpm-workspace.yaml", "a: [" + strings.Repeat("{a: b},", size/7) + "]\n"},
		"items":       {"pnpm-workspace.yaml", strings.Repeat(" ", size-200) + strings.Repeat("- ", 60) + "x\n"},
		"words":       {"Gemfile", fill("", "source ")},
		"in one line": {"Gemfile", fill("x", ",source:x\"a://\"")},
		"no address":  {"Gemfile", fill("x", ",source:x")},
		"groups":      {".yarnrc.yml", strings.Repeat("{npmRegistryServer: ", 60) + "[" + strings.Repeat("a,", size/2-1000) + "]" + strings.Repeat("}", 60)},
		"mirrors":     {".bundle/config", fill("", "MIRROR")},
		"java":        {".mvn/jvm.config", fill("", "-Duser.home ")},
		"tables":      {"uv.toml", "a=[" + strings.Repeat("{a=1},", size/6) + "]\n"},
		"dots":        {"uv.toml", "index-url" + strings.Repeat(".a", size/2) + "=1\n"},
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		got, _ := Read(c[0], []byte(c[1]))
		k := NewKnown(SetOf(c[0]))
		for _, p := range got {
			k.Judge(p.Address)
		}
		took := time.Since(start)
		runtime.ReadMemStats(&after)
		used := (after.TotalAlloc - before.TotalAlloc) >> 20
		t.Logf("%-12s %6d ms %5d MB", name, took.Milliseconds(), used)
		if used > 250 && !slow {
			t.Errorf("%s: %d MB", name, used)
		}
		if took > 10*time.Second && !slow || len(got) > maxPlaces {
			t.Errorf("%s: %v, %d places", name, took, len(got))
		}
	}
}

// A file with more places than that is not read to the end, and the first ones
// count.
func TestTooMany(t *testing.T) {
	for _, n := range []int{maxPlaces, maxPlaces + 1, maxFound + 1} {
		var s strings.Builder
		for i := range n {
			fmt.Fprintf(&s, "-i https://a%d.example\n", i)
		}
		all, err := Read("requirements.txt", []byte(s.String()))
		if len(all) != maxPlaces || (err != nil) != (n > maxPlaces) || all[0].Address != "https://a0.example" {
			t.Errorf("%d: %d places, %v", n, len(all), err)
		}
	}
}

// The limits of filling names in: what is left out keeps its line, and the file
// is one that was not read to the end.
func TestFill(t *testing.T) {
	values := func(name string, all ...string) (s string) {
		for _, v := range all {
			s += "<" + name + ">" + v + "</" + name + ">"
		}
		return s
	}
	read := func(properties string, urls ...string) (string, bool) {
		all, err := Read("pom.xml", []byte("<project><properties>"+properties+"</properties><repositories><repository>"+values("url", urls...)+"</repository></repositories></project>"))
		return show(all), err == nil
	}
	four := values("a", "1", "2", "3", "4")
	long := strings.Repeat("x", 1500)
	for name, c := range map[string]struct {
		properties, url, want string
		all                   bool
	}{
		"sixteen":       {four + values("b", "1", "2", "3", "4"), "${a}${b}", "1 11\n1 12\n1 13\n1 14\n1 21\n1 22\n1 23\n1 24\n1 31\n1 32\n1 33\n1 34\n1 41\n1 42\n1 43\n1 44", true},
		"more":          {four + values("b", "1", "2", "3", "4", "4") + values("c", "1", "2"), "https://${a}${b}${c}.example", "1 https://${}${}${}.example", false},
		"five and back": {four + values("a", "5", "https://a.example"), "${a}", "1 ${}", true},
		"a long text":   {values("a", strings.Repeat("x", maxAddress+1)), "https://a.example/${a}", "1 https://a.example/${}", true},
		"long together": {values("a", long), "https://a.example/${a}${a}", "1 https://a.example/${}${}", false},
	} {
		if got, all := read(c.properties, c.url); got != c.want || all != c.all {
			t.Errorf("%s: %q, all of it: %v", name, got, all)
		}
	}
	// The whole file has a limit too: here each address takes twenty steps, and
	// all of them are the same one.
	chain := values("c0", "https://a.example")
	for i := range 18 {
		chain += values(fmt.Sprint("c", i+1), fmt.Sprintf("${c%d}", i))
	}
	for n, want := range map[int]string{100: "1 https://a.example", 101: "1 https://a.example\n1 ${}"} {
		if got, all := read(chain, slices.Repeat([]string{"${c18}"}, n)...); got != want || all != (n == 100) {
			t.Errorf("%d addresses: %q, all of it: %v", n, got, all)
		}
	}
}

// pieces are what the files of the readers consist of. TestGrowth puts them
// together.
var pieces = map[Set]string{
	JavaScript: `registry|:|: |=| = |{|}|[|]|,|\n|  |- |a|"|'|#|npmRegistryServer|registries|@s|/|\\|$|${|install|scopes|url|.|"a://b"|BUN_CONFIG_REGISTRY`,
	Python:     `-i|--extra-index-url|--find|=| |\n|\\\n|"|'|a|a://b|#|[|]|[[|]]|{|}|,|.|index|index-url|url|tool|uv|"""|\r`,
	Ruby:       `source|:source| => |source:|,| |\n|;|{|"|'|"a://b"|#|#{|}|(|=begin\n|=end\n|do|x|\\|.|=|MIRROR|: |BUNDLE_SSL_A`,
	PHP:        `{|}|[|]|,|:|"repositories"|"url"|"type"|"a"|"composer"|"a://b"|\n|\\|"|config|1`,
	Rust:       `[|]|[[|]]|source|registries|registry|index|.|=| |\n|a|"a"|{|}|,|'|"""|#`,
	DotNet:     `<packagesources>|</packagesources>|<add key="a" value="b"/>|<a>|</a>|<propertygroup>|</propertygroup>|<restoresources>|</restoresources>|$(a)|a|;| |\n|<!--|-->|&lt;|<|<?xml version="1.0" encoding="latin1"?>|\xff`,
	Maven:      `<repositories><repository><url>|</url></repository></repositories>|<properties>|</properties>|<a>|</a>|${a}|a|\n|<!--|-->|<?xml version="1.0" encoding="latin1"?>|\xff| |-s|-Duser.home=|"|\\|#`,
	Gradle:     `repositories|maven|url|uri|publishing|(|)|{|}|"|'|"a://b"|${| |\n|;|//|/*|*/|=|.|,|a|\\|"""|systemProp.|http.proxyHost|\u0041`,
}

const (
	growthTries = 40 // for each name of a file; more of them search longer
	growthSize  = 64 << 10
)

// TestGrowth looks for a pattern of those pieces that makes a reader use more
// memory or time than the size of its file explains. It tries some and proves
// nothing about the others.
func TestGrowth(t *testing.T) {
	line := strings.NewReplacer(`\n`, "\n", `\r`, "\r", `\\`, `\`, `\xff`, "\xff")
	for _, name := range slices.Sorted(maps.Keys(readers)) {
		all := strings.Split(pieces[SetOf(name)], "|")
		random := rand.New(rand.NewPCG(1, uint64(len(name))))
		some := func(most int) (s string) {
			for range 1 + random.IntN(most) {
				s += line.Replace(all[random.IntN(len(all))])
			}
			return s
		}
		t.Run(name, func(t *testing.T) {
			tries := growthTries
			if slow {
				tries = 3
			}
			for range tries {
				head, open, unit, end := "", "", some(4), ""
				if random.IntN(2) == 0 {
					head = some(3)
				}
				if random.IntN(2) == 0 {
					n := []int{3, 60, growthSize / 40}[random.IntN(3)]
					open, end = strings.Repeat(some(3), n), strings.Repeat(some(2), n)
				}
				data := head + open + strings.Repeat(unit, growthSize/len(unit)) + end
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				start := time.Now()
				Read(name, []byte(data))
				took := time.Since(start)
				runtime.ReadMemStats(&after)
				if used := (after.TotalAlloc - before.TotalAlloc) / uint64(len(data)); !slow && (used > 1000 || took > 2*time.Second) {
					t.Errorf("%d bytes for each byte, %v: %.60q + %.60q + %q... + %.30q", used, took, head, open, unit, end)
				}
			}
		})
	}
}

// FuzzRead looks for a file that makes a reader crash.
func FuzzRead(f *testing.F) {
	names := slices.Sorted(maps.Keys(readers))
	f.Add(uint8(slices.Index(names, ".npmrc")), []byte("registry=https://a.example\n[x]\na = {b = 'c'}\n- d: [e, {f: g}]\n<a b=\"c\">d</a>"))
	f.Add(uint8(slices.Index(names, "build.gradle")), []byte("repositories { maven { url \"https://a.example\" } }"))
	f.Add(uint8(slices.Index(names, "pom.xml")), []byte(`<?xml version="1.0" encoding="latin1"?><?xml version="1.0" encoding="latin1"?><a>`+"\xff</a>"))
	f.Fuzz(func(t *testing.T, n uint8, data []byte) {
		all, _ := Read(names[int(n)%len(names)], data)
		k := NewKnown(SetOf(names[int(n)%len(names)]))
		for _, p := range all {
			if v := k.Judge(p.Address); strings.ContainsAny(v.Host, "@/?# \x1b\n") {
				t.Errorf("shows %q", v.Host)
			}
		}
	})
}
