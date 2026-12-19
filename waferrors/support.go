// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

package waferrors

import (
	"fmt"
	"runtime"
)

// UnsupportedOSArchError is a wrapper error type helping to handle the error
// case of trying to execute this package when the OS or architecture is not supported.
type UnsupportedOSArchError struct {
	OS   string
	Arch string
}

// Error returns a message that names the unsupported OS and architecture.
func (e UnsupportedOSArchError) Error() string {
	return fmt.Sprintf("unsupported OS/Arch: %s/%s", e.OS, e.Arch)
}

// UnsupportedGoVersionError is a wrapper error type helping to handle the error
// case of trying to execute this package when the Go version is not supported.
type UnsupportedGoVersionError struct{}

// Error returns a message that names the Go version in use and tells the user
// to update go-libddwaf.
func (e UnsupportedGoVersionError) Error() string {
	return fmt.Sprintf(
		"unsupported Go version: %s (try running `go get github.com/DataDog/go-libddwaf@latest`)",
		runtime.Version(),
	)
}

// CgoDisabledError reports that neither cgo, cgo bindings nor appsec is enabled.
type CgoDisabledError struct{}

// Error returns a message that explains that go-libddwaf is disabled without
// cgo, and lists the shared libraries that are needed at run time on Linux.
func (e CgoDisabledError) Error() string {
	return "go-libddwaf: cgo is disabled; enable cgo, use Go's cgo bindings, or build with -tags appsec. On Linux the WAF requires libdl.so.2, libpthread.so.0 and libc.so.6 at runtime"
}

// ManuallyDisabledError is a wrapper error type helping to handle the error
// case of trying to execute this package when the WAF has been manually disabled with
// the `datadog.no_waf` go build tag.
type ManuallyDisabledError struct{}

// Error returns a message that explains that the `datadog.no_waf` go build tag
// disabled the WAF.
func (e ManuallyDisabledError) Error() string {
	return "the WAF has been manually disabled using the `datadog.no_waf` go build tag"
}
