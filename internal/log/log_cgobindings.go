// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

//go:build (linux || darwin) && (amd64 || arm64) && !go1.29 && !datadog.no_waf && cgobindings

package log

import "C"
import "github.com/DataDog/go-libddwaf/v5/internal/unsafeutil"

//cgo:type nativeLevel DDWAF_LOG_LEVEL
type nativeLevel uint32

// CallbackFunctionPointer returns a pointer to the log callback function which
// can be used with libddwaf.
func CallbackFunctionPointer() uintptr {
	return uintptr(C.ddwafLogCallbackFnV5)
}

//export ddwafLogCallbackFnV5
func ddwafLogCallbackFnV5(level nativeLevel, fnPtr, filePtr *byte, line uint32, msgPtr *byte, length uint64) {
	logMessage(Level(level), unsafeutil.Gostring(fnPtr), unsafeutil.Gostring(filePtr), uint(line), unsafeutil.GostringSized(msgPtr, length))
}
