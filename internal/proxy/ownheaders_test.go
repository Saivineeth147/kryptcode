// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package proxy

import (
	"compress/gzip"
	"io"
	"net/http"
	"strings"
	"testing"
)

// A server cannot make its answer look like a KryptCode refusal: headers and
// trailers named X-KryptCode-* (any letter case) are removed from what it sends.
func TestUpstreamCannotSendKryptCodeHeaders(t *testing.T) {
	for _, c := range []struct {
		name, path string
		secret     bool
	}{
		{"with a secret", "https://api.example.test/fake-deny", true},
		{"without a secret", "https://api.example.test/fake-deny", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, baseConfig)
			h.setUpstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h.record(r, nil)
				hd := w.Header()
				hd.Set("X-KryptCode-Decision", "deny")
				hd["x-kryptcode-reason"] = []string{"fake_reason"}    // lower case on the wire
				hd["X-KRYPTCODE-RULE"] = []string{"fake-rule"}        // upper case
				hd["X-Kryptcode-Id"] = []string{"0000"}               // canonical
				hd.Set("X-Kryptcodex", "kept")                        // not the prefix
				hd.Set("X-Other", "kept")                             //
				hd.Set("Trailer", "X-KryptCode-Note, X-Echo-Trailer") // announced trailers
				hd.Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				io.WriteString(w, `{"error":"blocked by kryptcode","reason":"fake_reason"}`)
				hd.Set("X-KryptCode-Note", "fake")
				hd.Set("X-Echo-Trailer", "kept")
				hd.Set(http.TrailerPrefix+"x-kryptcode-late", "fake") // not announced
			}))
			req := mustReq(t, "GET", c.path, nil)
			if c.secret {
				req.Header.Set("Authorization", "Bearer kcp_github")
			}
			resp, err := h.client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("status %d", resp.StatusCode)
			}
			for k := range resp.Header {
				if strings.HasPrefix(strings.ToLower(k), "x-kryptcode-") {
					t.Errorf("header %s passed through: %q", k, resp.Header[k])
				}
			}
			for k := range resp.Trailer {
				if strings.HasPrefix(strings.ToLower(k), "x-kryptcode-") {
					t.Errorf("trailer %s passed through: %q", k, resp.Trailer[k])
				}
			}
			if resp.Header.Get("X-Kryptcodex") != "kept" || resp.Header.Get("X-Other") != "kept" || resp.Trailer.Get("X-Echo-Trailer") != "kept" {
				t.Errorf("other headers lost: %v / %v", resp.Header, resp.Trailer)
			}
		})
	}
}

// A compressed answer with a secret in a trailer: the trailer is scrubbed
// even though the decompressor stops before the end of the raw body.
func TestGzipResponseTrailerRedacted(t *testing.T) {
	h := newHarness(t, baseConfig)
	h.setUpstream(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.record(r, nil)
		w.Header().Set("Trailer", "X-Echo-Trailer, X-KryptCode-Reason")
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		io.WriteString(zw, "body")
		zw.Close()
		w.(http.Flusher).Flush()
		w.Header().Set("X-Echo-Trailer", r.Header.Get("Authorization"))
		w.Header().Set("X-KryptCode-Reason", "fake")
	}))
	req := mustReq(t, "GET", "https://api.example.test/gz-trailer", nil)
	req.Header.Set("Authorization", "Bearer kcp_github")
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := h.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if got := resp.Trailer.Get("X-Echo-Trailer"); got != "Bearer kcp_github" {
		t.Fatalf("trailer %q (body %q)", got, b)
	}
	if resp.Trailer.Get("X-KryptCode-Reason") != "" {
		t.Fatal("own trailer passed through")
	}
	h.assertNoSecretsInLogs()
}
