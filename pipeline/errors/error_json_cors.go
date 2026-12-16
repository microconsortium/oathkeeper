// Copyright © 2026 Ory Corp
// SPDX-License-Identifier: Apache-2.0

package errors

import (
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/urfave/negroni"
	"golang.org/x/net/http/httpguts"

	"github.com/ory/x/corsx"
)

type ErrorJSONCORS struct {
	Enabled          bool              `json:"enabled"`
	AllowCredentials bool              `json:"allow_credentials"`
	Statuses         []int             `json:"statuses"`
	Policies         []ErrorCORSPolicy `json:"policies"`
}

type ErrorCORSPolicy struct {
	Hosts          []string `json:"hosts"`
	AllowedOrigins []string `json:"allowed_origins"`
}

func (c *ErrorJSONCORS) wrap(w http.ResponseWriter, r *http.Request) http.ResponseWriter {
	if !c.Enabled || r.Method == http.MethodOptions {
		return w
	}

	rw := negroni.NewResponseWriter(w)
	rw.Before(func(w negroni.ResponseWriter) {
		if slices.Contains(c.Statuses, w.Status()) {
			c.setCORS(w.Header(), r)
		}
	})
	return rw
}

func (c *ErrorJSONCORS) setCORS(h http.Header, r *http.Request) {
	host := (&url.URL{Host: r.Host}).Hostname()
	var allowedOrigins []string
	for _, policy := range c.Policies {
		if slices.ContainsFunc(policy.Hosts, func(name string) bool { return strings.EqualFold(name, host) }) {
			allowedOrigins = policy.AllowedOrigins
			break
		}
	}
	// CheckOrigin treats an empty allowlist as allowing every origin.
	if len(allowedOrigins) == 0 {
		return
	}

	// Caches must distinguish rejected and missing origins from allowed ones too.
	vary := h.Values("Vary")
	if !httpguts.HeaderValuesContainsToken(vary, "Origin") && !httpguts.HeaderValuesContainsToken(vary, "*") {
		h.Add("Vary", "Origin")
	}

	origins := r.Header.Values("Origin")
	if len(origins) != 1 || !corsx.CheckOrigin(allowedOrigins, origins[0]) {
		return
	}
	h.Set("Access-Control-Allow-Origin", origins[0])
	if c.AllowCredentials {
		h.Set("Access-Control-Allow-Credentials", "true")
	}
}
