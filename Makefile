.PHONY: build test test-ci clean

build:
	CGO_ENABLED=0 go build -mod=readonly -trimpath -o sch ./cmd/sch

test:
	go test ./...

# The standalone shell Action has its own suite.
test-ci:
	@command -v bats >/dev/null 2>&1 || { echo "bats is required for the shell suite"; exit 1; }
	bats --print-output-on-failure tests/ci/

clean:
	rm -f ./sch
