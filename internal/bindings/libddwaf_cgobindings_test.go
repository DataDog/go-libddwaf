// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

//go:build (linux || darwin) && (amd64 || arm64) && !go1.29 && !datadog.no_waf && cgobindings

package bindings

import (
	"errors"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOpenWAFLibMissingSymbol(t *testing.T) {
	lib := "libc.so.6"
	if runtime.GOOS == "darwin" {
		lib = "/usr/lib/libSystem.B.dylib"
	}

	dl, err := openWAFLib(lib)
	require.Error(t, err)
	require.Nil(t, dl)
	cause := errors.Unwrap(err)
	require.ErrorContains(t, cause, "ddwaf_builder_add_or_update_config")
	require.ErrorContains(t, err, lib)
}
