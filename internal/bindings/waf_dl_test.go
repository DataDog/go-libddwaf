// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

//go:build (linux || darwin) && (amd64 || arm64) && !go1.29 && !datadog.no_waf && (cgo || cgobindings || appsec)

package bindings

import (
	"debug/elf"
	"debug/macho"
	"fmt"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/DataDog/go-libddwaf/v5/internal/lib"
)

func TestVerifyHeader(t *testing.T) {
	switch runtime.GOOS {
	case "linux":
		testVerifyELFHeader(t)
	case "darwin":
		testVerifyMachOHeader(t)
	default:
		panic(fmt.Sprintf("unexpected GOOS=%s", runtime.GOOS))
	}
}

// testVerifyELFHeader is here to ease the debug cases that will likely need
// to dive in the linker to debug because the error handling is very poor
func testVerifyELFHeader(t *testing.T) {
	path, closer, err := lib.DumpEmbeddedWAF()
	require.NoError(t, err)

	defer closer()

	elfFile, err := elf.Open(path)
	require.NoError(t, err)

	switch runtime.GOARCH {
	case "amd64":
		require.Equal(t, elf.EM_X86_64, elfFile.Machine)
	case "arm64":
		require.Equal(t, elf.EM_AARCH64, elfFile.Machine)
	default:
		panic(fmt.Sprintf("unexpected GOARCH=%s", runtime.GOARCH))
	}

	require.Equal(t, elf.ET_DYN, elfFile.Type)

	// libddwaf 2.2.1 links the libc, libdl and libpthread, and nothing else. In
	// particular it has no libm dependency: a process that did not load libm
	// could not resolve the symbols of such a library when loading it.
	//
	// This test checks the architecture, the file type and the declared NEEDED
	// dependencies only. It does not prove the identity of the library, and it
	// does not prove that no math symbol is left unresolved. The comparison with
	// the release bytes and the load and version tests cover those.
	libs, err := elfFile.ImportedLibraries()
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"libpthread.so.0", "libdl.so.2", "libc.so.6"}, libs)
}

// testVerifyMachOHeader is here to ease the debug cases that will likely need
// to dive in the linker to debug because the error handling is very poor
func testVerifyMachOHeader(t *testing.T) {
	path, closer, err := lib.DumpEmbeddedWAF()
	require.NoError(t, err)

	defer closer()

	machOFile, err := macho.Open(path)
	require.NoError(t, err)

	switch runtime.GOARCH {
	case "amd64":
		require.Equal(t, macho.CpuAmd64, machOFile.Cpu)
	case "arm64":
		require.Equal(t, macho.CpuArm64, machOFile.Cpu)
	default:
		panic(fmt.Sprintf("unexpected GOARCH=%s", runtime.GOARCH))
	}

	require.Equal(t, macho.TypeDylib, machOFile.Type)
}
