// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

//go:build (linux || darwin) && (amd64 || arm64) && !go1.29 && !datadog.no_waf && cgobindings

package bindings

import "C"
import (
	"fmt"
	"runtime/cgo"
)

// WAFLib binds the subset of ddwaf.h used by this package. Library holds the
// resolved symbols for the lifetime of the process; Open has no inverse.
//
//cgo:dynload WAFLib
type WAFLib struct {
	cgo.Library
	defaultAllocator WAFAllocator
}

func openWAFLib(path string) (*WAFLib, error) {
	dl, err := cgo.Open[WAFLib](path)
	if err != nil {
		return nil, fmt.Errorf("failed to load dynamic library %q: %w", path, err)
	}
	return dl, nil
}

// Close cannot unload a runtime/cgo.Library, even on a failed version probe.
func (*WAFLib) Close() error { return nil }

//cgo:func WAFLib.builderAddOrUpdateConfig ddwaf_builder_add_or_update_config
func (*WAFLib) builderAddOrUpdateConfig(WAFBuilder, *byte, uint32, *WAFObject, *WAFObject) bool

//cgo:func WAFLib.BuilderBuildInstance ddwaf_builder_build_instance
func (*WAFLib) BuilderBuildInstance(WAFBuilder) WAFHandle

//cgo:func WAFLib.BuilderDestroy ddwaf_builder_destroy
func (*WAFLib) BuilderDestroy(WAFBuilder)

//cgo:func WAFLib.builderGetConfigPaths ddwaf_builder_get_config_paths
func (*WAFLib) builderGetConfigPaths(WAFBuilder, *WAFObject, *byte, uint32) uint32

//cgo:func WAFLib.BuilderInit ddwaf_builder_init
func (*WAFLib) BuilderInit() WAFBuilder

//cgo:func WAFLib.builderRemoveConfig ddwaf_builder_remove_config
func (*WAFLib) builderRemoveConfig(WAFBuilder, *byte, uint32) bool

//cgo:func WAFLib.ContextDestroy ddwaf_context_destroy
func (*WAFLib) ContextDestroy(WAFContext)

//cgo:func WAFLib.ContextInit ddwaf_context_init
func (*WAFLib) ContextInit(WAFHandle, WAFAllocator) WAFContext

//cgo:func WAFLib.contextEval ddwaf_context_eval
func (*WAFLib) contextEval(WAFContext, *WAFObject, WAFAllocator, *WAFObject, uint64) WAFReturnCode

//cgo:func WAFLib.SubcontextInit ddwaf_subcontext_init
func (*WAFLib) SubcontextInit(WAFContext) WAFSubcontext

//cgo:func WAFLib.subcontextEval ddwaf_subcontext_eval
func (*WAFLib) subcontextEval(WAFSubcontext, *WAFObject, WAFAllocator, *WAFObject, uint64) WAFReturnCode

//cgo:func WAFLib.SubcontextDestroy ddwaf_subcontext_destroy
func (*WAFLib) SubcontextDestroy(WAFSubcontext)

//cgo:func WAFLib.Destroy ddwaf_destroy
func (*WAFLib) Destroy(WAFHandle)

//cgo:func WAFLib.getVersion ddwaf_get_version
func (*WAFLib) getVersion() *byte

//cgo:func WAFLib.knownActions ddwaf_known_actions
func (*WAFLib) knownActions(WAFHandle, *uint32) **byte

//cgo:func WAFLib.knownAddresses ddwaf_known_addresses
func (*WAFLib) knownAddresses(WAFHandle, *uint32) **byte

//cgo:func WAFLib.objectDestroy ddwaf_object_destroy
func (*WAFLib) objectDestroy(*WAFObject, WAFAllocator)

//cgo:func WAFLib.objectFromJSON ddwaf_object_from_json
func (*WAFLib) objectFromJSON(*WAFObject, *byte, uint32, WAFAllocator) bool

//cgo:func WAFLib.getDefaultAllocator ddwaf_get_default_allocator
func (*WAFLib) getDefaultAllocator() WAFAllocator

//cgo:func WAFLib.setLogCb ddwaf_set_log_cb
func (*WAFLib) setLogCb(uintptr, uint32) bool
