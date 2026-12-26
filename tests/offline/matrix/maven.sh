# A real parent POM must resolve before validate. Only the mirror URL is redirected.
set -eu
test -f .m2/settings.xml
repo=$PWD/repository
artifact="$repo/org/example/parent/1.0/parent-1.0.pom"
mkdir -p "$(dirname "$artifact")"
parent='<groupId>org.example</groupId><artifactId>parent</artifactId><version>1.0</version>'
echo "<project><modelVersion>4.0.0</modelVersion>$parent<packaging>pom</packaging></project>" > "$artifact"
echo "<project><modelVersion>4.0.0</modelVersion><parent>$parent<relativePath/></parent>
<artifactId>child</artifactId><packaging>pom</packaging></project>" > pom.xml
sed "s|https://repo.maven.apache.org/maven2|file://$repo|g" .m2/settings.xml > guarded.xml
sed 's|<checksumPolicy>fail|<checksumPolicy>warn|g' guarded.xml > relaxed.xml
resolve() {
    mvn -B -ntp -s "$1.xml" "-Dmaven.repo.local=$HOME/$2" validate >"$2.log" 2>&1
}
printf '%040d\n' 0 > "$artifact.sha1"
resolve relaxed control || { tail -20 control.log; exit 1; }
grep -qi 'checksum' control.log
if resolve guarded rejected; then echo 'unexpected resolution'; exit 1; fi
grep -qi 'checksum validation failed' rejected.log || { tail -20 rejected.log; exit 1; }
sha1sum "$artifact" | cut -d' ' -f1 > "$artifact.sha1"
resolve guarded correct || { tail -20 correct.log; exit 1; }
echo "Maven $2 required matching parent POM checksums"

# Build extensions are resolved through the plugin repository list. Use a
# data-only jar so the two lists are exercised independently of each other.
ext="$repo/org/example/lab-extension/1.0"
mkdir -p "$ext"
pom="$ext/lab-extension-1.0.pom"
jarfile="$ext/lab-extension-1.0.jar"
coords='<groupId>org.example</groupId><artifactId>lab-extension</artifactId><version>1.0</version>'
echo "<project><modelVersion>4.0.0</modelVersion>$coords</project>" >"$pom"
echo "<project><modelVersion>4.0.0</modelVersion><groupId>org.example</groupId>
<artifactId>lab</artifactId><version>1</version><build><extensions><extension>
$coords</extension></extensions></build></project>" >pom.xml
jar cf "$jarfile" pom.xml
sha1sum "$pom" | cut -d' ' -f1 > "$pom.sha1"
printf '%040d\n' 0 > "$jarfile.sha1"
resolve relaxed plugin_control || { tail -20 plugin_control.log; exit 1; }
cmp "$jarfile" plugin_control/org/example/lab-extension/1.0/lab-extension-1.0.jar
if resolve guarded plugin_failed; then echo 'unexpected plugin acceptance'; exit 1; fi
grep -qi 'checksum validation failed' plugin_failed.log || { tail -20 plugin_failed.log; exit 1; }
grep -F 'lab-extension:jar:1.0' plugin_failed.log | grep -qi 'checksum validation failed' || { tail -20 plugin_failed.log; exit 1; }
sha1sum "$jarfile" | cut -d' ' -f1 > "$jarfile.sha1"
resolve guarded plugin_ok || { tail -20 plugin_ok.log; exit 1; }
cmp "$jarfile" plugin_ok/org/example/lab-extension/1.0/lab-extension-1.0.jar
echo "Maven $2 required matching build extension checksums"
