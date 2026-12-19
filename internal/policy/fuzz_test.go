// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"net/url"
	"strings"
	"testing"
)

// A normalized host must be stable, and a host pattern must never match
// a host that differs from it outside the rules the docs give.
func FuzzSplitHostPort(f *testing.F) {
	for _, s := range []string{"api.github.com:443", "[::1]:8443", "API.Example.COM.", "::ffff:127.0.0.1", "a..b", "x:0", "évil.com"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		h, p, err := SplitHostPort(in, 443)
		if err != nil {
			return
		}
		if p < 1 || p > 65535 {
			t.Fatalf("%q: port %d", in, p)
		}
		again, err := NormalizeHost(h)
		if err != nil || again != h {
			t.Fatalf("%q: normalized %q is not stable (%q, %v)", in, h, again, err)
		}
		if strings.ContainsAny(h, " /\\%@?#") {
			t.Fatalf("%q: host %q has characters a host cannot have", in, h)
		}
		exact, err := ParseHostPattern(h)
		if err != nil || !exact.Match(h, p) {
			t.Fatalf("%q: host %q does not match itself", in, h)
		}
	})
}

// A path accepted by CleanPath has no dot segments, no doubled slashes and
// nothing that a second decode could turn into a separator or a dot.
func FuzzCleanPath(f *testing.F) {
	for _, s := range []string{"/v1/messages", "/a/../b", "//x", "/a/%2e%2e/b", "/a/%252e%252e/b", "/a/./b", "/", "/x/", "/a%2Fb"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		decoded, err := url.PathUnescape(raw)
		if err != nil {
			return
		}
		c, ok := CleanPath(decoded, raw)
		if !ok {
			return
		}
		for _, seg := range strings.Split(c, "/") {
			if seg == ".." || seg == "." {
				t.Fatalf("%q: cleaned path %q keeps a dot segment", raw, c)
			}
		}
		if strings.Contains(c, "//") || strings.Contains(c, "\\") {
			t.Fatalf("%q: cleaned path %q has a doubled separator", raw, c)
		}
		if again, err := url.PathUnescape(c); err == nil && again != c {
			for _, seg := range strings.Split(again, "/") {
				if seg == ".." || seg == "." || strings.ContainsAny(seg, "\\") {
					t.Fatalf("%q: a second decode of %q gives %q", raw, c, again)
				}
			}
		}
	})
}
