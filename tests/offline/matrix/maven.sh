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
