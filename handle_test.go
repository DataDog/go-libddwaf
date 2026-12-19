// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

//go:build !ci && (amd64 || arm64) && (linux || darwin) && !go1.29 && !datadog.no_waf && (cgo || cgobindings || appsec)

package libddwaf

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/DataDog/go-libddwaf/v5/waferrors"
)

func TestHandleRefcountStress(t *testing.T) {
	handle := &Handle{}
	handle.refCounter.Store(1)

	var wg sync.WaitGroup
	barrier := make(chan struct{})

	for range 100 {
		wg.Go(func() {
			<-barrier
			for range 100 {
				if handle.retain() {
					handle.Close()
				}
			}
		})
	}

	close(barrier)
	wg.Wait()

	require.EqualValues(t, 1, handle.refCounter.Load())
	require.Zero(t, handle.addRefCounter(-1))
	require.Zero(t, handle.refCounter.Load())
}

func TestHandleRefcountUnderflowSilentInProd(t *testing.T) {
	handle := &Handle{}
	handle.refCounter.Store(1)

	result := handle.addRefCounter(-2)

	require.Zero(t, result)
	require.Zero(t, handle.refCounter.Load())
}

func TestHandleCloseNilReceiverDoesNotPanic(t *testing.T) {
	var handle *Handle

	require.NotPanics(t, func() {
		handle.Close()
	})
}

func TestHandleNewContext(t *testing.T) {
	waf, _, err := newDefaultHandle(t, newArachniTestRule(t, []ruleInput{{Address: "server.request.headers.no_cookies", KeyPath: []string{"user-agent"}}}, nil))
	require.NoError(t, err)
	t.Cleanup(func() { waf.Close() })

	t.Run("nil-context-returns-ErrNilContext", func(t *testing.T) {
		wafCtx, err := waf.NewContext(nil) //nolint:staticcheck // intentionally testing nil context handling
		require.Nil(t, wafCtx)
		require.EqualError(t, err, "Handle.NewContext: nil context.Context")
		require.ErrorIs(t, err, waferrors.ErrNilContext)
	})

	t.Run("cancelled-context-returns-context-error", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		wafCtx, err := waf.NewContext(ctx)
		require.Nil(t, wafCtx)
		require.ErrorIs(t, err, context.Canceled)
	})

	t.Run("deadline-exceeded-context-returns-context-error", func(t *testing.T) {
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()

		wafCtx, err := waf.NewContext(ctx)
		require.Nil(t, wafCtx)
		require.ErrorIs(t, err, context.DeadlineExceeded)
	})
}
