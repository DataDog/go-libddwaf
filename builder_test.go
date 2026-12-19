// Unless explicitly stated otherwise all files in this repository are licensed
// under the Apache License Version 2.0.
// This product includes software developed at Datadog (https://www.datadoghq.com/).
// Copyright 2016-present Datadog, Inc.

//go:build (amd64 || arm64) && (linux || darwin) && !go1.29 && !datadog.no_waf && (cgo || cgobindings || appsec)

package libddwaf

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/DataDog/go-libddwaf/v5/internal/invariant"
	"github.com/DataDog/go-libddwaf/v5/timer"
)

func requireConfigPaths(t *testing.T, b *Builder, filter string, expected []string) {
	t.Helper()
	paths, err := b.ConfigPaths(filter)
	require.NoError(t, err)
	require.Equal(t, expected, paths)
}

// runBuilder builds a new handle from the builder, and runs the data in a new
// context made from that handle.
func runBuilder(t *testing.T, b *Builder, data RunAddressData) Result {
	t.Helper()
	handle, err := b.Build()
	require.NoError(t, err)
	require.NotNil(t, handle)
	t.Cleanup(func() { handle.Close() })

	ctx, err := handle.NewContext(context.Background(), timer.WithBudget(timer.UnlimitedBudget))
	require.NoError(t, err)
	require.NotNil(t, ctx)
	t.Cleanup(func() { ctx.Close() })

	res, err := ctx.Run(context.Background(), data)
	require.NoError(t, err)
	return res
}

func TestBuilder(t *testing.T) {
	if supported, err := Usable(); !supported || err != nil {
		t.Skipf("target is not supported by the WAF: %v", err)
	}

	validRule := map[string]any{
		"id":   "ua0-600-12x",
		"name": "Arachni",
		"tags": map[string]any{
			"type":     "security_scanner",
			"category": "attack_attempt",
		},
		"conditions": []map[string]any{
			{
				"operator": "match_regex",
				"parameters": map[string]any{
					"inputs": []map[string]any{
						{"address": "server.request.headers.no_cookies"},
					},
					"regex": "^Arachni",
				},
			},
		},
	}

	t.Run("recommended ruleset", func(t *testing.T) {
		builder, err := NewBuilder()
		require.NoError(t, err)
		require.NotNil(t, builder)
		t.Cleanup(func() { builder.Close() })

		requireConfigPaths(t, builder, "", []string{})
		handle, err := builder.Build()
		require.Error(t, err)
		require.Nil(t, handle)

		diag, err := builder.AddDefaultRecommendedRuleset()
		require.NoError(t, err)
		assert.NotEmpty(t, diag.Version)
		assert.NotEmpty(t, diag.Rules.Loaded)

		requireConfigPaths(t, builder, "", []string{defaultRecommendedRulesetPath})

		diag, err = builder.AddDefaultRecommendedRuleset()
		require.NoError(t, err)
		assert.NotEmpty(t, diag.Version)
		assert.NotEmpty(t, diag.Rules.Loaded)
		requireConfigPaths(t, builder, "", []string{defaultRecommendedRulesetPath})

		hdl, err := builder.Build()
		require.NoError(t, err)
		require.NotNil(t, hdl)
		hdl.Close()

		require.True(t, builder.RemoveDefaultRecommendedRuleset())
		requireConfigPaths(t, builder, "", []string{})
		hdl, err = builder.Build()
		require.Error(t, err)
		require.Nil(t, hdl)

		require.False(t, builder.RemoveDefaultRecommendedRuleset())
		requireConfigPaths(t, builder, "", []string{})

		diag, err = builder.AddDefaultRecommendedRuleset()
		require.NoError(t, err)
		assert.NotEmpty(t, diag.Version)
		assert.NotEmpty(t, diag.Rules.Loaded)
		hdl, err = builder.Build()
		require.NoError(t, err)
		require.NotNil(t, hdl)
		hdl.Close()
	})

	t.Run("accepts a valid ruleset", func(t *testing.T) {
		builder, err := NewBuilder()
		require.NoError(t, err)
		require.NotNil(t, builder)
		t.Cleanup(func() { builder.Close() })

		requireConfigPaths(t, builder, "", []string{})
		handle, err := builder.Build()
		require.Error(t, err)
		require.Nil(t, handle)

		rules := map[string]any{
			"version": "2.1",
			"rules":   []map[string]any{validRule},
		}
		diag, err := builder.AddOrUpdateConfig("test/config", rules)
		require.NoError(t, err)
		require.Equal(t, Diagnostics{Rules: &Feature{Loaded: []string{"ua0-600-12x"}}}, diag)

		requireConfigPaths(t, builder, "", []string{"test/config"})
		handle, err = builder.Build()
		require.NoError(t, err)
		require.NotNil(t, handle)
		t.Cleanup(func() { handle.Close() })

		ctx, err := handle.NewContext(context.Background(), timer.WithBudget(timer.UnlimitedBudget))
		require.NoError(t, err)
		require.NotNil(t, ctx)
		t.Cleanup(func() { ctx.Close() })

		res, err := ctx.Run(context.Background(), RunAddressData{Data: map[string]any{"server.request.headers.no_cookies": []string{"Arachni/v1"}}})
		require.NoError(t, err)
		require.NotEmpty(t, res.Events)
	})

	t.Run("accepts (and ignores) an unknown operator", func(t *testing.T) {
		builder, err := NewBuilder()
		require.NoError(t, err)
		require.NotNil(t, builder)
		t.Cleanup(func() { builder.Close() })

		const (
			ruleId      = "new-operator-rule"
			newOperator = "made_up_operator_which_does_not_exist_and_never_will_exist"
		)

		rules := map[string]any{
			"version": "2.1",
			"rules": []map[string]any{
				validRule,
				{
					"id":   ruleId,
					"name": "Rule with 'new' operator",
					"tags": map[string]any{
						"type":     "phony",
						"category": "new-operator",
					},
					"conditions": []map[string]any{
						{
							"parameters": map[string]any{
								"inputs": []map[string]any{
									{"address": "http.client_ip"},
								},
							},
							"operator": newOperator,
						},
					},
					"transformers": []string{},
					"on_match":     []string{"block"},
				},
			},
		}
		diag, err := builder.AddOrUpdateConfig("/", rules)
		require.NoError(t, err)
		require.Contains(t, diag.Rules.Failed, ruleId)
		require.Equal(t, diag.Rules.Warnings, map[string][]string{"unknown operator: '" + newOperator + "'": {ruleId}})
	})

	t.Run("accepts partially invalid input", func(t *testing.T) {
		for _, field := range []string{
			"custom_rules",
			"exclusions",
			"rules",
			"rules_data",
			"rules_override",
			"processors",
			"scanners",
		} {
			builder, err := NewBuilder()
			require.NoError(t, err)
			require.NotNil(t, builder)
			t.Cleanup(func() { builder.Close() })
			_, err = builder.AddOrUpdateConfig("/", map[string]any{
				"version": "2.1",
				"rules":   []map[string]any{maps.Clone(validRule)},
			})
			require.NoError(t, err)

			t.Run(field, func(t *testing.T) {
				rules := map[string]any{"version": "2.1", field: 1337.42}
				_, err := builder.AddOrUpdateConfig("/broken", rules)
				require.ErrorIs(t, err, errUpdateFailed)
				// libddwaf 2.2.0 and later do not keep a rejected config path.
				requireConfigPaths(t, builder, "", []string{"/"})
				waf, err := builder.Build()
				require.NoError(t, err)
				require.NotNil(t, waf)
				t.Cleanup(func() { waf.Close() })
			})
		}
	})

	// libddwaf 2.2.0 and later: a rejected config that is a map is not registered
	// anymore, and it replaces (so removes) the config previously known by its path.
	// A rejected config that is not a map is rejected before the path lookup, so
	// the previous config of that path stays in place.
	t.Run("config rejection", func(t *testing.T) {
		malformedVersion := func() map[string]any {
			// The version is not valid, so the whole config is rejected.
			return map[string]any{"version": "not-a-version", "rules": []map[string]any{maps.Clone(validRule)}}
		}
		runData := RunAddressData{Data: map[string]any{"server.request.headers.no_cookies": []string{"Arachni/v1"}}}

		// baseRule matches another address and has another rule ID, so that a handle
		// can be built from /base alone, and so that events can only come from /target.
		baseRule := map[string]any{
			"id":   "base-rule",
			"name": "Base",
			"tags": map[string]any{
				"type":     "security_scanner",
				"category": "attack_attempt",
			},
			"conditions": []map[string]any{
				{
					"operator": "match_regex",
					"parameters": map[string]any{
						"inputs": []map[string]any{
							{"address": "base.input"},
						},
						"regex": "^never-matches$",
					},
				},
			},
		}

		// newBuilderWithTarget returns a builder with /base and /target, and checks that /target matches.
		newBuilderWithTarget := func(t *testing.T) *Builder {
			t.Helper()
			builder, err := NewBuilder()
			require.NoError(t, err)
			t.Cleanup(func() { builder.Close() })

			_, err = builder.AddOrUpdateConfig("/base", map[string]any{"version": "2.1", "rules": []map[string]any{baseRule}})
			require.NoError(t, err)
			_, err = builder.AddOrUpdateConfig("/target", map[string]any{"version": "2.1", "rules": []map[string]any{maps.Clone(validRule)}})
			require.NoError(t, err)
			paths, err := builder.ConfigPaths("")
			require.NoError(t, err)
			require.ElementsMatch(t, []string{"/base", "/target"}, paths)
			require.NotEmpty(t, runBuilder(t, builder, runData).Events, "the /target rule must match before the update")
			return builder
		}

		t.Run("new path, map", func(t *testing.T) {
			builder, err := NewBuilder()
			require.NoError(t, err)
			t.Cleanup(func() { builder.Close() })
			_, err = builder.AddOrUpdateConfig("/", map[string]any{"version": "2.1", "rules": []map[string]any{maps.Clone(validRule)}})
			require.NoError(t, err)

			_, err = builder.AddOrUpdateConfig("/malformed", malformedVersion())
			require.ErrorIs(t, err, errUpdateFailed)
			requireConfigPaths(t, builder, "", []string{"/"})
		})

		t.Run("existing path, map: removed with its rules", func(t *testing.T) {
			builder := newBuilderWithTarget(t)

			_, err := builder.AddOrUpdateConfig("/target", malformedVersion())
			require.ErrorIs(t, err, errUpdateFailed)

			paths, err := builder.ConfigPaths("")
			require.NoError(t, err)
			require.ElementsMatch(t, []string{"/base"}, paths)

			// A new handle (and a new context from it) does not have the old rules of /target anymore.
			require.Empty(t, runBuilder(t, builder, runData).Events)
		})

		t.Run("existing path, not a map: kept with its rules", func(t *testing.T) {
			builder := newBuilderWithTarget(t)

			_, err := builder.AddOrUpdateConfig("/target", []any{"not", "a", "map"})
			require.ErrorIs(t, err, errUpdateFailed)

			paths, err := builder.ConfigPaths("")
			require.NoError(t, err)
			require.ElementsMatch(t, []string{"/base", "/target"}, paths)

			// A new handle (and a new context from it) still has the old rules of /target.
			require.NotEmpty(t, runBuilder(t, builder, runData).Events)
		})
	})

	t.Run("updating rules", func(t *testing.T) {
		runData := RunAddressData{
			Data: map[string]any{"my.input": "Arachni"},
		}

		builder, err := NewBuilder()
		require.NoError(t, err)
		t.Cleanup(func() { builder.Close() })

		_, err = builder.AddOrUpdateConfig("/", map[string]any{
			"version": "2.1",
			"rules": []map[string]any{
				{
					"id":   "ua0-600-12x",
					"name": "Arachni",
					"tags": map[string]any{
						"type":     "security_scanner",
						"category": "attack_attempt",
					},
					"conditions": []map[string]any{
						{
							"operator": "match_regex",
							"parameters": map[string]any{
								"inputs": []map[string]any{
									{"address": "my.input"},
								},
								"regex": "^Arachni",
							},
						},
					},
				},
			},
		})
		require.NoError(t, err)

		waf, err := builder.Build()
		require.NoError(t, err)
		require.NotNil(t, waf)
		firstWaf := waf
		t.Cleanup(func() { firstWaf.Close() })
		ctx, err := waf.NewContext(context.Background(), timer.WithBudget(timer.UnlimitedBudget))
		require.NoError(t, err)
		require.NotNil(t, ctx)
		firstCtx := ctx
		t.Cleanup(func() { firstCtx.Close() })
		res, err := ctx.Run(context.Background(), runData)
		require.NoError(t, err)
		require.NotEmpty(t, res.Events)
		require.Empty(t, res.Actions)

		_, err = builder.AddOrUpdateConfig("/", map[string]any{
			"version": "2.1",
			"rules": []map[string]any{
				{
					"id":   "ua0-600-12x",
					"name": "Arachni",
					"tags": map[string]any{
						"type":     "security_scanner",
						"category": "attack_attempt",
					},
					"conditions": []map[string]any{
						{
							"operator": "match_regex",
							"parameters": map[string]any{
								"inputs": []map[string]any{
									{"address": "my.input"},
								},
								"regex": "^Arachni",
							},
						},
					},
					"on_match": []string{"block"},
				},
			},
		})
		require.NoError(t, err)

		waf, err = builder.Build()
		require.NoError(t, err)
		require.NotNil(t, waf)
		secondWaf := waf
		t.Cleanup(func() { secondWaf.Close() })
		ctx, err = waf.NewContext(context.Background(), timer.WithBudget(timer.UnlimitedBudget))
		require.NoError(t, err)
		require.NotNil(t, ctx)
		secondCtx := ctx
		t.Cleanup(func() { secondCtx.Close() })
		res, err = ctx.Run(context.Background(), runData)
		require.NoError(t, err)
		require.NotEmpty(t, res.Events)

		action, _ := res.Actions["block_request"].(map[string]any)
		require.NotNil(t, action)
		require.Equal(t, action["grpc_status_code"], uint64(10))
		require.Equal(t, action["status_code"], uint64(403))
		require.Equal(t, action["type"], "auto")
		require.NotEmpty(t, action["security_response_id"])
	})

	t.Run("DataDog/appsec-event-rules", func(t *testing.T) {
		t.Log("GITHUB_TOKEN not set; testing bundled ruleset only")

		releasesPayload, err := os.ReadFile("testdata/github-releases-latest.json")
		require.NoError(t, err)
		rulesPayload, err := os.ReadFile("testdata/github-recommended.json")
		require.NoError(t, err)

		mux := http.NewServeMux()
		mux.HandleFunc("/repos/DataDog/appsec-event-rules/releases/latest", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(releasesPayload)
		})
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(rulesPayload)
		})
		ts := httptest.NewServer(mux)
		t.Cleanup(ts.Close)

		req, err := http.NewRequest(http.MethodGet, ts.URL+"/repos/DataDog/appsec-event-rules/releases/latest", nil)
		require.NoError(t, err)

		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)

		var release struct {
			TagName string `json:"tag_name"`
		}
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&release))

		req, err = http.NewRequest(http.MethodGet, ts.URL+"/DataDog/appsec-event-rules/refs/tags/"+release.TagName+"/build/recommended.json", nil)
		require.NoError(t, err)

		resp, err = http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)

		var rules map[string]any
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&rules))

		builder, err := NewBuilder()
		require.NoError(t, err)
		t.Cleanup(func() { builder.Close() })

		diags, err := builder.AddOrUpdateConfig("/", rules)
		t.Logf("diags: %#v", diags)
		require.NoError(t, err)

		handle, err := builder.Build()
		require.NoError(t, err)
		require.NotNil(t, handle)
		t.Cleanup(func() { handle.Close() })
	})

	t.Run("blank-string-encoding", func(t *testing.T) {
		var rulesJSON = `{
			"version": "2.1",
			"metadata": {
				"rules_version": "1.2.6"
			},
			"rules": [
				{
					"id": "canary_rule4",
					"name": "Canary 4",
					"tags": {
						"type": "security_scanner",
						"category": "attack_attempt"
					},
					"conditions": [
						{
							"parameters": {
								"inputs": [
									{
										"address": "server.request.headers.no_cookies",
										"key_path": [
											"user-agent"
										]
									}
								],
								"regex": "^Canary\\/v4"
							},
							"operator": "match_regex"
						}
					],
					"on_match": [
						"block4"
					]
				}
			],
			"actions": [
				{
					"id": "block4",
					"type": "redirect_request",
					"parameters": {
						"status_code": 303,
						"location": ""
					}
				}
			]
		}
		`

		builder, err := NewBuilder()
		require.NoError(t, err)
		t.Cleanup(func() { builder.Close() })

		dec := json.NewDecoder(bytes.NewReader([]byte(rulesJSON)))
		dec.UseNumber()

		var rules map[string]any
		require.NoError(t, dec.Decode(&rules))

		diag, err := builder.AddOrUpdateConfig("/", rules)
		require.NoError(t, err)
		diag.EachFeature(func(name string, feat *Feature) {
			assert.Empty(t, feat.Error, "feature %s has top-level error", name)
			assert.Empty(t, feat.Errors, "feature %s has errors", name)
			assert.Empty(t, feat.Warnings, "feature %s has warnings", name)
		})

		waf, err := builder.Build()
		require.NoError(t, err)
		require.NotNil(t, waf)
		t.Cleanup(func() { waf.Close() })

		ctx, err := waf.NewContext(context.Background(), timer.WithBudget(time.Hour))
		require.NoError(t, err)
		t.Cleanup(func() { ctx.Close() })

		res, err := ctx.Run(context.Background(), RunAddressData{
			Data: map[string]any{
				"server.request.headers.no_cookies": map[string][]string{
					"user-agent": {"Canary/v4 bazinga"},
				},
			},
		})
		require.NoError(t, err)
		assert.NotEmpty(t, res.Events)
		assert.NotEmpty(t, res.Actions)
	})
}

func TestBuilderConcurrentUsePanics(t *testing.T) {
	if !invariant.Active() {
		t.Skip("requires -tags=ci to verify concurrent-use detection")
	}
	if supported, err := Usable(); !supported || err != nil {
		t.Skipf("target is not supported by the WAF: %v", err)
	}

	builder, err := NewBuilder()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { builder.Close() })

	var wg sync.WaitGroup
	barrier := make(chan struct{})
	panicked := make(chan bool, 2)

	for range 2 {
		wg.Go(func() {
			defer func() {
				if r := recover(); r != nil {
					panicked <- true
				}
			}()
			<-barrier
			builder.acquire()
			time.Sleep(10 * time.Millisecond)
			builder.release()
		})
	}

	close(barrier)
	wg.Wait()
	close(panicked)

	count := 0
	for range panicked {
		count++
	}
	if count == 0 {
		t.Fatal("expected at least one panic for concurrent use")
	}
}

func TestBuilderSequentialUseOK(t *testing.T) {
	if supported, err := Usable(); !supported || err != nil {
		t.Skipf("target is not supported by the WAF: %v", err)
	}

	builder, err := NewBuilder()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { builder.Close() })

	builder.acquire()
	builder.release()
	builder.acquire()
	builder.release()
}
