// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

//go:build (linux || darwin) && (amd64 || arm64) && !go1.29 && !datadog.no_waf && (cgo || cgobindings || appsec)

package bindings

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"unsafe"

	"github.com/DataDog/go-libddwaf/v5/internal/lib"
	"github.com/DataDog/go-libddwaf/v5/internal/log"
	"github.com/DataDog/go-libddwaf/v5/internal/unsafeutil"
)

func newWAFLib() (dl *WAFLib, err error) {
	path, closer, err := lib.DumpEmbeddedWAF()
	if err != nil {
		return nil, fmt.Errorf("failed to dump embedded WAF library: %w", err)
	}
	defer func() {
		if rmErr := closer(); rmErr != nil {
			err = errors.Join(err, fmt.Errorf("error removing %s: %w", path, rmErr))
		}
	}()

	dl, err = openWAFLib(path)
	if err != nil {
		return nil, err
	}
	if _, err = tryCall(dl.Version); err != nil {
		err = fmt.Errorf("calling ddwaf_get_version after Dlopen: %w", err)
		if closeErr := dl.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("error closing the shared libddwaf library: %w", closeErr))
		}
		return nil, err
	}
	dl.defaultAllocator = dl.getDefaultAllocator()
	if level := log.LevelNamed(os.Getenv(log.EnvVarLogLevel)); level != log.LevelOff {
		dl.setLogCb(log.CallbackFunctionPointer(), uint32(level))
	}
	return dl, nil
}

// Version returned string is a static string so we do not need to free it
func (waf *WAFLib) Version() string {
	return unsafeutil.Gostring(waf.getVersion())
}

// DefaultAllocator returns the cached default allocator.
func (waf *WAFLib) DefaultAllocator() WAFAllocator {
	return waf.defaultAllocator
}

// BuilderAddOrUpdateConfig adds or updates a configuration based on the
// given path, which must be a unique identifier for the provided configuration.
// Returns false in case of an error.
func (waf *WAFLib) BuilderAddOrUpdateConfig(builder WAFBuilder, path string, config, diags *WAFObject) bool {
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(config)
	pinner.Pin(diags)
	return waf.builderAddOrUpdateConfig(builder, unsafeutil.Cstring(&pinner, path), uint32(len(path)), config, diags)
}

// BuilderRemoveConfig removes a configuration based on the provided path.
// Returns false in case of an error.
func (waf *WAFLib) BuilderRemoveConfig(builder WAFBuilder, path string) bool {
	var pinner runtime.Pinner
	defer pinner.Unpin()
	return waf.builderRemoveConfig(builder, unsafeutil.Cstring(&pinner, path), uint32(len(path)))
}

// BuilderGetConfigPaths returns the list of currently loaded paths.
func (waf *WAFLib) BuilderGetConfigPaths(builder WAFBuilder, filter string) ([]string, error) {
	var paths WAFObject
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(&paths)
	filterData := unsafeutil.StringData(filter)
	if filterData != nil {
		pinner.Pin(filterData)
	}
	count := waf.builderGetConfigPaths(builder, &paths, filterData, uint32(len(filter)))
	defer waf.ObjectDestroy(&paths, waf.defaultAllocator)

	list := make([]string, 0, count)
	items, err := paths.ArrayValues()
	if err != nil {
		return nil, fmt.Errorf("failed to decode config paths array for filter %q: %w", filter, err)
	}
	for i, item := range items {
		path, err := item.StringValue()
		if err != nil {
			return nil, fmt.Errorf("failed to decode config path %d for filter %q: %w", i, filter, err)
		}
		list = append(list, path)
	}
	return list, nil
}

// KnownAddresses returns the addresses that the rules of handle can use.
func (waf *WAFLib) KnownAddresses(handle WAFHandle) []string {
	return knownX(handle, waf.knownAddresses)
}

// KnownActions returns the actions that the rules of handle can produce.
func (waf *WAFLib) KnownActions(handle WAFHandle) []string {
	return knownX(handle, waf.knownActions)
}

func knownX(handle WAFHandle, lookup func(WAFHandle, *uint32) **byte) []string {
	var count uint32
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(&count)
	items := lookup(handle, &count)
	if items == nil || count == 0 {
		return nil
	}
	// The library owns both the array and its strings until handle destruction.
	values := make([]string, count)
	for i, item := range unsafe.Slice(items, count) {
		values[i] = unsafeutil.Gostring(item)
	}
	return values
}

// ContextEval performs a matching operation on the provided data.
//
// Parameters:
//   - context: WAF context for this evaluation
//   - data: Map of addresses to values for evaluation (will be stored by context)
//   - alloc: Allocator used to free the data after context destruction (can be 0 to not free)
//   - result: Output object for events, actions, duration, timeout, attributes
//   - timeout: Maximum time budget in microseconds
func (waf *WAFLib) ContextEval(context WAFContext, data *WAFObject, alloc WAFAllocator, result *WAFObject, timeout uint64) WAFReturnCode {
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(data)
	pinner.Pin(result)
	return waf.contextEval(context, data, alloc, result, timeout)
}

// SubcontextEval performs a matching operation on the provided data within a subcontext.
//
// Parameters:
//   - subcontext: WAF subcontext for this evaluation
//   - data: Map of addresses to values for evaluation
//   - alloc: Allocator used to free the data after subcontext destruction (can be 0 to not free)
//   - result: Output object for events, actions, duration, timeout, attributes
//   - timeout: Maximum time budget in microseconds
func (waf *WAFLib) SubcontextEval(subcontext WAFSubcontext, data *WAFObject, alloc WAFAllocator, result *WAFObject, timeout uint64) WAFReturnCode {
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(data)
	pinner.Pin(result)
	return waf.subcontextEval(subcontext, data, alloc, result, timeout)
}

// ObjectDestroy frees the memory contained within the object using the provided allocator.
// The allocator should be the same one that was used to allocate the object's contents,
// or the default allocator if the object was created by the WAF library.
func (waf *WAFLib) ObjectDestroy(obj *WAFObject, alloc WAFAllocator) {
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(obj)
	waf.objectDestroy(obj, alloc)
}

// ObjectFromJSON parses the JSON document in json into a WAFObject, using alloc
// to allocate the object data. The boolean result is false when libddwaf could
// not parse the document.
func (waf *WAFLib) ObjectFromJSON(json []byte, alloc WAFAllocator) (WAFObject, bool) {
	var obj WAFObject
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pinner.Pin(&obj)
	jsonData := unsafeutil.SliceData(json)
	if jsonData != nil {
		pinner.Pin(jsonData)
	}
	ok := waf.objectFromJSON(&obj, jsonData, uint32(len(json)), alloc)
	return obj, ok
}
