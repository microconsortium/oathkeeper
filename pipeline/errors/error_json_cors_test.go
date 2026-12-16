// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package errors_test

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/ory/oathkeeper/helper"
	"github.com/ory/oathkeeper/internal"
)

const corsConfig = `{"verbose":true,"cors":{
	"enabled":true, "statuses":[403], "allow_credentials":true,
	"policies":[
		{"hosts":["api.test","proxy.test"], "allowed_origins":["https://app.test","https://*.dev.test","http://localhost:3000"]},
		{"hosts":["cp.test"], "allowed_origins":["https://admin.test"]}
	]
}}`

func TestErrorJSONCORS(t *testing.T) {
	handler, err := internal.NewRegistry(internal.NewConfigurationWithDefaults()).PipelineErrorHandler("json")
	require.NoError(t, err)

	for _, tc := range []struct {
		name, host, origin string
		allow, vary        bool
	}{
		{"exact", "api.test", "https://app.test", true, true},
		{"port", "API.test:443", "http://localhost:3000", true, true},
		{"second host", "proxy.test", "https://feature-123.dev.test", true, true},
		{"separate policy", "cp.test", "https://admin.test", true, true},
		{"wrong policy", "cp.test", "https://app.test", false, true},
		{"unknown host", "other.test", "https://app.test", false, false},
		{"missing", "api.test", "", false, true},
		{"opaque", "api.test", "null", false, true},
		{"wrong scheme", "api.test", "http://a.dev.test", false, true},
		{"wrong port", "api.test", "https://a.dev.test:8443", false, true},
		{"nested", "api.test", "https://a.b.dev.test", true, true},
		{"nested wrong policy", "cp.test", "https://a.b.dev.test", false, true},
		{"apex", "api.test", "https://dev.test", false, true},
		{"suffix", "api.test", "https://a.dev.test.evil.test", false, true},
		// Match raw Origin values exactly as corsx.CheckOrigin does, without URL parsing.
		{"empty label", "api.test", "https://.dev.test", true, true},
		{"empty nested label", "api.test", "https://a..dev.test", true, true},
		{"literal wildcard", "api.test", "https://*.dev.test", true, true},
		{"query", "api.test", "https://evil.test?x=a.dev.test", true, true},
		{"fragment", "api.test", "https://evil.test#a.dev.test", true, true},
		{"userinfo", "api.test", "https://x@a.dev.test", true, true},
		{"path", "api.test", "https://evil.test/a.dev.test", true, true},
		{"multiple", "api.test", "https://app.test,https://admin.test", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "https://"+tc.host+"/", nil)
			if tc.origin != "" {
				r.Header["Origin"] = strings.Split(tc.origin, ",")
			}
			w := httptest.NewRecorder()
			w.Header().Add("Vary", "Accept-Encoding")
			require.NoError(t, handler.Handle(w, r, json.RawMessage(corsConfig), nil, fmt.Errorf("wrapped: %w", &helper.ErrForbidden)))
			res := w.Result()
			require.NoError(t, res.Body.Close())
			require.Equal(t, 403, res.StatusCode)
			if tc.allow {
				assert.Equal(t, []string{tc.origin}, res.Header.Values("Access-Control-Allow-Origin"))
				assert.Equal(t, []string{"true"}, res.Header.Values("Access-Control-Allow-Credentials"))
			} else {
				assert.Empty(t, res.Header.Values("Access-Control-Allow-Origin"))
				assert.Empty(t, res.Header.Values("Access-Control-Allow-Credentials"))
			}
			vary := []string{"Accept-Encoding"}
			if tc.vary {
				vary = append(vary, "Origin")
			}
			assert.Equal(t, vary, res.Header.Values("Vary"))
		})
	}
}

func TestErrorJSONCORSOptions(t *testing.T) {
	handler, err := internal.NewRegistry(internal.NewConfigurationWithDefaults()).PipelineErrorHandler("json")
	require.NoError(t, err)
	for _, tc := range []struct {
		name, method, config, vary string
		err                        error
		status                     int
		allow, credentials         bool
	}{
		{"unset", "GET", "{}", "*", &helper.ErrForbidden, 403, false, false},
		{"disabled", "GET", `{"cors":{"enabled":false}}`, "*", &helper.ErrForbidden, 403, false, false},
		{"preflight", "OPTIONS", corsConfig, "*", &helper.ErrForbidden, 403, false, false},
		{"unauthorized", "GET", corsConfig, "*", &helper.ErrUnauthorized, 401, false, false},
		{"internal", "GET", corsConfig, "*", fmt.Errorf("internal"), 500, false, false},
		{"custom statuses", "GET", strings.Replace(corsConfig, "[403]", "[401,403]", 1), "*", &helper.ErrUnauthorized, 401, true, true},
		{"no cookies", "GET", strings.Replace(corsConfig, `"allow_credentials":true`, `"allow_credentials":false`, 1), "Accept, origin", &helper.ErrForbidden, 403, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, "https://api.test/", nil)
			r.Header.Set("Origin", "https://app.test")
			w := httptest.NewRecorder()
			w.Header().Set("Vary", tc.vary)
			require.NoError(t, handler.Handle(w, r, json.RawMessage(tc.config), nil, tc.err))
			assert.Equal(t, tc.status, w.Code)
			assert.Equal(t, tc.allow, w.Header().Get("Access-Control-Allow-Origin") != "")
			assert.Equal(t, tc.credentials, w.Header().Get("Access-Control-Allow-Credentials") != "")
			assert.Equal(t, []string{tc.vary}, w.Header().Values("Vary"))
		})
	}
}

func TestErrorJSONCORSVary(t *testing.T) {
	handler, err := internal.NewRegistry(internal.NewConfigurationWithDefaults()).PipelineErrorHandler("json")
	require.NoError(t, err)
	for _, tc := range []struct {
		name          string
		before, after []string
	}{
		{"missing", nil, []string{"Origin"}},
		{"separate lines", []string{"Accept", "Accept-Encoding, oRiGiN"}, []string{"Accept", "Accept-Encoding, oRiGiN"}},
		{"wildcard", []string{"Accept", "*"}, []string{"Accept", "*"}},
		{"different token", []string{"X-Origin"}, []string{"X-Origin", "Origin"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "https://api.test/", nil)
			r.Header.Set("Origin", "https://app.test")
			w := httptest.NewRecorder()
			for _, value := range tc.before {
				w.Header().Add("Vary", value)
			}
			require.NoError(t, handler.Handle(w, r, json.RawMessage(corsConfig), nil, &helper.ErrForbidden))
			res := w.Result()
			require.NoError(t, res.Body.Close())
			assert.Equal(t, tc.after, res.Header.Values("Vary"))
		})
	}
}

func TestErrorJSONCORSInvalidConfig(t *testing.T) {
	conf := internal.NewConfigurationWithDefaults()
	for _, config := range []string{
		`{"cors":{"enabled":true}}`,
		strings.Replace(corsConfig, "[403]", "[200]", 1),
		strings.Replace(corsConfig, `["https://admin.test"]`, "[]", 1),
		strings.Replace(corsConfig, "https://app.test", "*", 1),
		strings.Replace(corsConfig, "api.test", "*.test", 1),
		strings.Replace(corsConfig, "https://app.test", "https://app.test/path", 1),
	} {
		var dest any
		require.Error(t, conf.ErrorHandlerConfig("json", json.RawMessage(config), &dest), config)
	}
}
