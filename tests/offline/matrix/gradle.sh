set -eu
init=.gradle/init.d/supply-chain-security.gradle
test -s "$init"
echo "rootProject.name='lab'" >settings.gradle
cat >build.gradle <<'EOF'
repositories { maven { url = uri('http://127.0.0.1:9/') } }
tasks.register('lab') { doLast { println 'FIXTURE_OK' } }
EOF
build() {
    gradle --offline --no-daemon -Dorg.gradle.jvmargs=-Xmx256m --console=plain lab >"$1.log" 2>&1
}
mv "$init" saved
build control || { tail -18 control.log; exit 1; }
grep -q FIXTURE_OK control.log
mv saved "$init"
if build insecure; then echo 'unexpected HTTP repository'; exit 1; fi
grep -q 'Insecure HTTP repository blocked' insecure.log || { tail -18 insecure.log; exit 1; }
sed -i 's|http:|https:|' build.gradle
build secure || { tail -18 secure.log; exit 1; }
grep -q FIXTURE_OK secure.log
cat >build.gradle <<'EOF'
repositories { maven { url = uri('https://127.0.0.1:9/'); artifactUrls 'http://127.0.0.1:9/' } }
tasks.register('lab') { doLast { println 'FIXTURE_OK' } }
EOF
if build artifacts; then echo 'unexpected HTTP address for artifacts'; exit 1; fi
grep -q 'Insecure HTTP repository blocked' artifacts.log || { tail -18 artifacts.log; exit 1; }
echo "Gradle $2 rejected HTTP repository configuration"

# Resolve a dynamic selector from an actual local repository, then pin it.
mkdir -p repo/org/example/fixture/1.0
cat >repo/org/example/fixture/maven-metadata.xml <<'XML'
<metadata><groupId>org.example</groupId><artifactId>fixture</artifactId><versioning>
<latest>1.0</latest><release>1.0</release><versions><version>1.0</version></versions>
</versioning></metadata>
XML
cat >repo/org/example/fixture/1.0/fixture-1.0.pom <<'XML'
<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId>
<artifactId>fixture</artifactId><version>1.0</version></project>
XML
jar cf repo/org/example/fixture/1.0/fixture-1.0.jar settings.gradle
cat >build.gradle <<'EOF'
repositories { maven { url = uri('repo') } }
configurations { labFiles }
dependencies { labFiles 'org.example:fixture:1.+' }
tasks.register('lab') {
    doLast { println "RESOLVED " + configurations.labFiles.singleFile.name }
}
EOF
mv "$init" saved
build unrestricted || { tail -16 unrestricted.log; exit 1; }
grep -q 'RESOLVED fixture-1.0.jar' unrestricted.log
mv saved "$init"
if build dynamic; then echo 'unexpected dynamic resolution'; exit 1; fi
grep -qi 'disallows usage of dynamic versions' dynamic.log || { tail -18 dynamic.log; exit 1; }
sed -i 's/fixture:1\.+/fixture:1.0/' build.gradle
build pinned || { tail -16 pinned.log; exit 1; }
grep -q 'RESOLVED fixture-1.0.jar' pinned.log
echo "Gradle $2 resolved the pin and refused the dynamic selector"

# A changing module can have a fixed version string.
sed -i "s/labFiles 'org.example:fixture:1.0'/labFiles('org.example:fixture:1.0') { changing = true }/" build.gradle
grep -q 'changing = true' build.gradle
mv "$init" saved
build mutable_control || { tail -16 mutable_control.log; exit 1; }
grep -q 'RESOLVED fixture-1.0.jar' mutable_control.log
mv saved "$init"
if build mutable; then echo 'unexpected changing module resolution'; exit 1; fi
grep -qi 'disallows usage of changing versions' mutable.log || { tail -18 mutable.log; exit 1; }
echo "Gradle $2 refused a changing module with a pinned version"
