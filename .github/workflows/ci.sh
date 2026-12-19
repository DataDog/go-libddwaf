#!/bin/sh -ex

export DD_APPSEC_WAF_TIMEOUT=10m
export DD_APPSEC_WAF_LOG_FILTER="@ waf[.]cpp:"

GOVERSION="$(go env GOVERSION)"
GOOS="$(go env GOOS)"
GOARCH="$(go env GOARCH)"

contains() {
    case $1 in
        *"$2"*) return 0;;
        *) return 1;;
    esac
}

# Return true if the current OS is not Windows
WAF_ENABLED=$([ "$GOOS" = "windows" ] && echo false || echo true)

if contains "$GOVERSION" devel; then
    WAF_ENABLED=maybe
fi

# run is the main function that runs the tests
# It takes 2 arguments:
# - $1: whether the WAF is enabled or not (true or false)
# - $2: the tags to use for the tests (e.g. "appsec,cgo")
run() {
    waf_enabled="$1"
    tags="ci,$(echo "$2" | sed 's/cgo//')"
    nproc=$(getconf _NPROCESSORS_ONLN)
    test_tags="$2,$GOOS,$GOARCH"
    cgo=$(contains "$2" cgo && echo 1 || echo 0)

    # Only the root package reads these settings. Custom test flags would be
    # passed to every package's test binary and rejected by subpackages.
    export GO_LIBDDWAF_TEST_WAF_SUPPORTED="$waf_enabled"
    export GO_LIBDDWAF_TEST_WAF_BUILD_TAGS="$test_tags"

    # COVERAGE is set by the CI on a single matrix entry to avoid duplicate uploads.
    cover=""
    if [ "${COVERAGE:-}" = "true" ] && [ "$2" = "appsec" ]; then
        cover="-coverprofile=coverage.out"
    fi

    echo "Running matrix $test_tags where the WAF is enablement is ${waf_enabled}..."
    env CGO_ENABLED="$cgo" go test $cover -shuffle=on -tags="$tags" ./...

    if [ "$waf_enabled" != true ]; then
        return
    fi

    if [ "$cgo" = "1" ]; then
        echo "Running again with cgo options (cgocheck & race) enabled..."
        env "GOEXPERIMENT=cgocheck2" CGO_ENABLED=1 go test -race -shuffle=on -tags="$tags" ./...
    fi

    echo "Running again $nproc times in parralel"
    env CGO_ENABLED="$cgo" go test -shuffle=on -parallel $((nproc / 4 + 1)) -count="$nproc" -tags="$tags" ./...
}

run "$WAF_ENABLED" appsec                # WAF enabled (but not on windows)
run false                                # CGO Disabled
run false datadog.no_waf                 # WAF manually disabled
run false datadog.no_waf,appsec          # CGO disabled with appsec explicitely enabled but WAF manually disabled

# Check if we are running on Alpine and install the required dependencies for cgo
if [ -f /etc/os-release ] && grep -q Alpine < /etc/os-release; then
  apk add gcc musl-dev libc6-compat
fi

run "$WAF_ENABLED" cgo                   # WAF enabled (but not on windows)
run false datadog.no_waf,cgo             # WAF manually disabled and CGO enabled

# The bindings-only mode sets neither the cgo tag nor our appsec tag.
# Assert support explicitly: otherwise a disabled WAF can pass a reduced suite.
case "$GOVERSION:$GOOS:$GOARCH" in
    *go1.28*:linux:amd64|*go1.28*:linux:arm64|*go1.28*:darwin:amd64|*go1.28*:darwin:arm64)
        export GOEXPERIMENT=cgobindings
        export GO_LIBDDWAF_TEST_WAF_SUPPORTED=true
        export GO_LIBDDWAF_TEST_WAF_BUILD_TAGS="bindings,$GOOS,$GOARCH"
        deps=$(CGO_ENABLED=bindings CC=/bin/false go list -deps .)
        if echo "$deps" | grep -Fxq 'github.com/ebitengine/purego'; then
            echo "bindings unexpectedly pulled in purego" >&2
            exit 1
        fi
        CGO_ENABLED=bindings CC=/bin/false go test -shuffle=on -tags=ci ./...
        export GO_LIBDDWAF_TEST_WAF_BUILD_TAGS="bindings,cgo,$GOOS,$GOARCH"
        CGO_ENABLED=1 go test -shuffle=on -tags=ci ./...
        ;;
esac
