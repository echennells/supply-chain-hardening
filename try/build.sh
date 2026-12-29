set -euo pipefail
version=dev
if [ "$GITHUB_REF_TYPE" = tag ]; then
  prerelease='^v3\.[0-9]+\.[0-9]+-[0-9A-Za-z.-]+$'
  [[ "$GITHUB_REF_NAME" =~ $prerelease ]] || { echo "::error::this tag is not a prerelease of v3"; exit 1; }
  version=$GITHUB_REF_NAME
fi
mkdir "$RUNNER_TEMP/sch"
for t in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  os=${t%/*} arch=${t#*/} ext=
  if [ "$os" = windows ]; then ext=.exe; fi
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -mod=readonly -trimpath -buildvcs=false \
    -ldflags "-X main.version=$version" -o "$RUNNER_TEMP/sch/sch-$os-$arch$ext" ./cmd/sch
done
cd "$RUNNER_TEMP/sch"
sha256sum sch-*
"./sch-$(go env GOOS)-$(go env GOARCH)$(go env GOEXE)" version
