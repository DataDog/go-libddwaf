// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

//go:build (linux || darwin) && (amd64 || arm64) && !go1.29 && !datadog.no_waf && (cgo || appsec) && !cgobindings

package bindings

import (
	"errors"
	"fmt"
	"unsafe"

	"github.com/ebitengine/purego"
)

// WAFLib holds the dynamically resolved libddwaf symbols for purego calls.
type WAFLib struct {
	symbols          wafSymbols
	handle           uintptr
	defaultAllocator WAFAllocator
}

func openWAFLib(path string) (*WAFLib, error) {
	handle, err := purego.Dlopen(path, purego.RTLD_LOCAL|purego.RTLD_NOW)
	if err != nil {
		return nil, fmt.Errorf("failed to load dynamic library %q: %w", path, err)
	}
	symbols, err := newWafSymbols(handle)
	if err != nil {
		if closeErr := purego.Dlclose(handle); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("error closing the shared libddwaf library: %w", closeErr))
		}
		return nil, err
	}
	return &WAFLib{symbols: symbols, handle: handle}, nil
}

func (waf *WAFLib) Close() error {
	return purego.Dlclose(waf.handle)
}

func (waf *WAFLib) getVersion() *byte {
	return (*byte)(cPointer(waf.syscall(waf.symbols.getVersion)))
}

func (waf *WAFLib) getDefaultAllocator() WAFAllocator {
	return WAFAllocator(waf.syscall(waf.symbols.getDefaultAllocator))
}

func (waf *WAFLib) BuilderInit() WAFBuilder {
	return WAFBuilder(waf.syscall(waf.symbols.builderInit))
}

func (waf *WAFLib) builderAddOrUpdateConfig(builder WAFBuilder, path *byte, length uint32, config, diags *WAFObject) bool {
	return byte(waf.syscall(waf.symbols.builderAddOrUpdateConfig,
		uintptr(builder), uintptr(unsafe.Pointer(path)), uintptr(length),
		uintptr(unsafe.Pointer(config)), uintptr(unsafe.Pointer(diags)),
	)) != 0
}

func (waf *WAFLib) builderRemoveConfig(builder WAFBuilder, path *byte, length uint32) bool {
	return byte(waf.syscall(waf.symbols.builderRemoveConfig,
		uintptr(builder), uintptr(unsafe.Pointer(path)), uintptr(length),
	)) != 0
}

func (waf *WAFLib) BuilderBuildInstance(builder WAFBuilder) WAFHandle {
	return WAFHandle(waf.syscall(waf.symbols.builderBuildInstance, uintptr(builder)))
}

func (waf *WAFLib) builderGetConfigPaths(builder WAFBuilder, paths *WAFObject, filter *byte, length uint32) uint32 {
	return uint32(waf.syscall(waf.symbols.builderGetConfigPaths,
		uintptr(builder), uintptr(unsafe.Pointer(paths)), uintptr(unsafe.Pointer(filter)), uintptr(length),
	))
}

func (waf *WAFLib) BuilderDestroy(builder WAFBuilder) {
	waf.syscall(waf.symbols.builderDestroy, uintptr(builder))
}

func (waf *WAFLib) setLogCb(cb uintptr, level uint32) bool {
	return byte(waf.syscall(waf.symbols.setLogCb, cb, uintptr(level))) != 0
}

func (waf *WAFLib) Destroy(handle WAFHandle) {
	waf.syscall(waf.symbols.destroy, uintptr(handle))
}

func (waf *WAFLib) knownAddresses(handle WAFHandle, count *uint32) **byte {
	return (**byte)(cPointer(waf.syscall(waf.symbols.knownAddresses, uintptr(handle), uintptr(unsafe.Pointer(count)))))
}

func (waf *WAFLib) knownActions(handle WAFHandle, count *uint32) **byte {
	return (**byte)(cPointer(waf.syscall(waf.symbols.knownActions, uintptr(handle), uintptr(unsafe.Pointer(count)))))
}

func (waf *WAFLib) ContextInit(handle WAFHandle, outputAlloc WAFAllocator) WAFContext {
	return WAFContext(waf.syscall(waf.symbols.contextInit, uintptr(handle), uintptr(outputAlloc)))
}

func (waf *WAFLib) contextEval(context WAFContext, data *WAFObject, alloc WAFAllocator, result *WAFObject, timeout uint64) WAFReturnCode {
	return WAFReturnCode(waf.syscall(waf.symbols.contextEval,
		uintptr(context), uintptr(unsafe.Pointer(data)), uintptr(alloc), uintptr(unsafe.Pointer(result)), uintptr(timeout),
	))
}

func (waf *WAFLib) ContextDestroy(context WAFContext) {
	waf.syscall(waf.symbols.contextDestroy, uintptr(context))
}

func (waf *WAFLib) SubcontextInit(context WAFContext) WAFSubcontext {
	return WAFSubcontext(waf.syscall(waf.symbols.subcontextInit, uintptr(context)))
}

func (waf *WAFLib) subcontextEval(subcontext WAFSubcontext, data *WAFObject, alloc WAFAllocator, result *WAFObject, timeout uint64) WAFReturnCode {
	return WAFReturnCode(waf.syscall(waf.symbols.subcontextEval,
		uintptr(subcontext), uintptr(unsafe.Pointer(data)), uintptr(alloc), uintptr(unsafe.Pointer(result)), uintptr(timeout),
	))
}

func (waf *WAFLib) SubcontextDestroy(subcontext WAFSubcontext) {
	waf.syscall(waf.symbols.subcontextDestroy, uintptr(subcontext))
}

func (waf *WAFLib) objectDestroy(obj *WAFObject, alloc WAFAllocator) {
	waf.syscall(waf.symbols.objectDestroy, uintptr(unsafe.Pointer(obj)), uintptr(alloc))
}

func (waf *WAFLib) objectFromJSON(obj *WAFObject, data *byte, length uint32, alloc WAFAllocator) bool {
	return byte(waf.syscall(waf.symbols.objectFromJSON,
		uintptr(unsafe.Pointer(obj)), uintptr(unsafe.Pointer(data)), uintptr(length), uintptr(alloc),
	)) != 0
}

// syscall is the only way to make C calls with this interface.
// purego implementation limits the number of arguments to 9, it will panic if more are provided
// Note: `purego.SyscallN` has 3 return values: these are the following:
//
//	1st - The return value is a pointer or a int of any type
//	2nd - The return value is a float
//	3rd - The value of `errno` at the end of the call
//
//go:uintptrescapes
func (waf *WAFLib) syscall(fn uintptr, args ...uintptr) uintptr {
	ret, _, _ := purego.SyscallN(fn, args...)
	return ret
}

// cPointer returns addr as an unsafe.Pointer. It does not copy the memory at
// addr.
//
// This is a `go vet` (unsafeptr) workaround for C addresses, not a repair
// under a documented unsafe.Pointer rule. A direct unsafe.Pointer(addr) is the
// same operation for a C address, but vet reports it. The expression below
// reads the bits of addr as a pointer, so vet accepts it (see
// https://github.com/golang/go/issues/58625, "Alternatives"). purego uses the
// same form for the pointer results of RegisterFunc.
//
// Only use cPointer for an address that libddwaf returned (memory that C
// allocated and owns). Never use it for a Go address: the Go GC neither moves
// nor tracks C memory, but it does move and track Go memory, and a uintptr
// does not keep its target alive. go vet cannot check this precondition.
//
// When Go accepts uintptr-to-Pointer conversions for addresses that are
// allocated outside of Go (golang/go#58625), replace the calls with
// unsafe.Pointer(addr) and remove this function.
func cPointer(addr uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&addr))
}
