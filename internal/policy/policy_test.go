// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"net/url"
	"testing"
)

func TestNormalizeHost(t *testing.T) {
	ok := map[string]string{
		"API.Example.COM.": "api.example.com",
		"[::1]":            "::1",
		"::ffff:127.0.0.1": "127.0.0.1",
		"[2001:DB8::1]":    "2001:db8::1",
		"10.0.0.1":         "10.0.0.1",
	}
	for in, want := range ok {
		got, err := NormalizeHost(in)
		if err != nil || got != want {
			t.Errorf("%q: got %q err %v want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "exa mple.com", "a..b", "évil.com", "a%2eb", "fe80::1%eth0", "x/y"} {
		if _, err := NormalizeHost(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestSplitHostPort(t *testing.T) {
	cases := []struct {
		in   string
		host string
		port int
	}{
		{"api.github.com:443", "api.github.com", 443},
		{"API.GitHub.com", "api.github.com", 443},
		{"[::1]:8443", "::1", 8443},
		{"[::1]", "::1", 443},
	}
	for _, c := range cases {
		h, p, err := SplitHostPort(c.in, 443)
		if err != nil || h != c.host || p != c.port {
			t.Errorf("%q: got %q %d %v", c.in, h, p, err)
		}
	}
	for _, bad := range []string{"host:0", "host:99999", "[::1", "[::1]x", "host:abc"} {
		if _, _, err := SplitHostPort(bad, 443); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestHostPattern(t *testing.T) {
	type c struct {
		pat  string
		host string
		port int
		want bool
	}
	cases := []c{
		{"*.github.com", "api.github.com", 443, true},
		{"*.github.com", "github.com", 443, false},
		{"*.github.com", "evilgithub.com", 443, false},
		{"*.github.com", "github.com.evil.com", 443, false},
		{"github.com", "github.com", 8080, true},
		{"github.com:443", "github.com", 8080, false},
		{"GitHub.COM.", "github.com", 443, true},
		{"[::1]:8443", "::1", 8443, true},
		{"::1", "::1", 1, true},
		{"*", "anything.example", 1, true},
	}
	for _, x := range cases {
		hp, err := ParseHostPattern(x.pat)
		if err != nil {
			t.Fatalf("%q: %v", x.pat, err)
		}
		if got := hp.Match(x.host, x.port); got != x.want {
			t.Errorf("%q vs %s:%d got %v", x.pat, x.host, x.port, got)
		}
	}
	for _, bad := range []string{"", "api.*.com", "*github.com", "**.x.com", "x.com:0"} {
		if _, err := ParseHostPattern(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestMatchPath(t *testing.T) {
	cases := []struct {
		g, p string
		want bool
	}{
		{"/v1/**", "/v1/messages", true},
		{"/v1/**", "/v1", true},
		{"/v1/**", "/v2/messages", false},
		{"/repos/*/issues", "/repos/foo/issues", true},
		{"/repos/*/issues", "/repos/foo/bar/issues", false},
		{"/**/issues", "/a/b/c/issues", true},
		{"/", "/", true},
		{"/x", "/x/", false},
	}
	for _, c := range cases {
		if got := MatchPath(c.g, c.p); got != c.want {
			t.Errorf("%q %q got %v", c.g, c.p, got)
		}
	}
}

func TestCleanPath(t *testing.T) {
	good := map[[2]string]string{
		{"/v1/messages", "/v1/messages"}: "/v1/messages",
		{"/v1/", "/v1/"}:                 "/v1/",
		{"", ""}:                         "/",
		{"/a;v=1/b", "/a;v=1/b"}:         "/a;v=1/b",
		{"/a/b..;", "/a/b..;"}:           "/a/b..;",
		{"/a/...;", "/a/...;"}:           "/a/...;",
	}
	for in, want := range good {
		got, ok := CleanPath(in[0], in[1])
		if !ok || got != want {
			t.Errorf("%v: got %q %v", in, got, ok)
		}
	}
	bad := [][2]string{
		{"/v1/../admin", "/v1/../admin"},
		{"/v1/./x", "/v1/./x"},
		{"//admin", "//admin"},
		{"/v1/a/b", "/v1/a%2Fb"},
		{"/v1/../admin", "/v1/%2e%2e/admin"},
		{"/a\\b", "/a%5Cb"},
		{"/v1/%2e%2e/admin", "/v1/%252e%252e/admin"},
		{"/a%2Fb", "/a%252Fb"},
		{"relative", "relative"},
		{"/repos/me/mine/..;/other", "/repos/me/mine/..;/other"},
		{"/repos/me/mine/..;x=1/other", "/repos/me/mine/..;x=1/other"},
		{"/repos/me/mine/..;/other", "/repos/me/mine/..%3b/other"},
		{"/repos/me/mine/..;/other", "/repos/me/mine/..%3B/other"},
		{"/a/.;/b", "/a/.;/b"},
		{"/a/;/b", "/a/;/b"},
		{"/a/;x/b", "/a/;x/b"},
		{"/..;/admin", "/..;/admin"},
		{"/a/..;", "/a/..;"},
	}
	for _, in := range bad {
		if _, ok := CleanPath(in[0], in[1]); ok {
			t.Errorf("%v: expected refusal", in)
		}
	}
}

func TestDecideFirstMatchAndDefault(t *testing.T) {
	gh, _ := ParseHostPattern("api.github.com")
	p := Policy{Default: Deny, Rules: []Rule{
		{Name: "no-delete", Hosts: []HostPattern{gh}, Methods: []string{"DELETE"}, Action: Deny},
		{Name: "gh", Hosts: []HostPattern{gh}, Paths: []string{"/repos/**"}, Action: Allow},
		{Name: "only-ci", Hosts: []HostPattern{gh}, Agents: []string{"ci"}, Action: Allow},
	}}
	cases := []struct {
		req  Request
		want Action
		rule string
	}{
		{Request{Agent: "a", Method: "GET", Host: "api.github.com", Port: 443, Path: "/repos/x"}, Allow, "gh"},
		{Request{Agent: "a", Method: "DELETE", Host: "api.github.com", Port: 443, Path: "/repos/x"}, Deny, "no-delete"},
		{Request{Agent: "a", Method: "GET", Host: "api.github.com", Port: 443, Path: "/user"}, Deny, "default"},
		{Request{Agent: "ci", Method: "GET", Host: "api.github.com", Port: 443, Path: "/user"}, Allow, "only-ci"},
		{Request{Agent: "a", Method: "GET", Host: "evil.com", Port: 443, Path: "/"}, Deny, "default"},
	}
	for _, c := range cases {
		d := p.Decide(c.req)
		if d.Action != c.want || d.Rule != c.rule {
			t.Errorf("%+v: got %v/%s", c.req, d.Action, d.Rule)
		}
	}
	if !p.HostReachable("a", "api.github.com", 443) || p.HostReachable("a", "evil.com", 443) {
		t.Error("HostReachable wrong")
	}
}

func TestDenyAndAskMatchOtherSpellings(t *testing.T) {
	gh, _ := ParseHostPattern("api.github.com")
	p := Policy{Default: Deny, Rules: []Rule{
		{Name: "no-prod-delete", Hosts: []HostPattern{gh}, Methods: []string{"DELETE"}, Paths: []string{"/repos/acme/prod"}, Action: Deny},
		{Name: "no-prod-settings", Hosts: []HostPattern{gh}, Paths: []string{"/repos/acme/prod/**"}, Methods: []string{"PATCH"}, Action: Deny},
		{Name: "ask-hooks", Hosts: []HostPattern{gh}, Paths: []string{"/repos/*/*/hooks/"}, Action: Ask},
		{Name: "exact-allow", Hosts: []HostPattern{gh}, Paths: []string{"/repos/acme/Readme"}, Action: Allow},
		{Name: "gh", Hosts: []HostPattern{gh}, Paths: []string{"/repos/**"}, Action: Allow},
	}}
	req := func(m, path string) Request {
		return Request{Agent: "a", Method: m, Host: "api.github.com", Port: 443, Path: path}
	}
	cases := []struct {
		req  Request
		want Action
		rule string
	}{
		{req("DELETE", "/repos/acme/prod"), Deny, "no-prod-delete"},
		{req("DELETE", "/repos/acme/prod/"), Deny, "no-prod-delete"},
		{req("DELETE", "/repos/acme/Prod"), Deny, "no-prod-delete"},
		{req("DELETE", "/REPOS/ACME/PROD/"), Deny, "no-prod-delete"},
		{req("DELETE", "/repos/acme/prod;x"), Deny, "no-prod-delete"},
		{req("DELETE", "/repos/acme;v=1/prod;x/"), Deny, "no-prod-delete"},
		{req("PATCH", "/repos/acme/prod;x/settings"), Deny, "no-prod-settings"},
		{req("PATCH", "/repos/Acme/PROD"), Deny, "no-prod-settings"},
		{req("GET", "/repos/a/b/Hooks"), Ask, "ask-hooks"},
		{req("GET", "/repos/a/b/hooks"), Ask, "ask-hooks"},
		{req("DELETE", "/repos/acme/prod2"), Allow, "gh"},
		{req("DELETE", "/repos/acme/staging"), Allow, "gh"},
		// Allow rules stay exact: another spelling falls through to later rules.
		{req("GET", "/repos/acme/Readme"), Allow, "exact-allow"},
		{req("GET", "/repos/acme/readme"), Allow, "gh"},
	}
	for _, c := range cases {
		d := p.Decide(c.req)
		if d.Action != c.want || d.Rule != c.rule {
			t.Errorf("%s %s: got %v/%s, want %v/%s", c.req.Method, c.req.Path, d.Action, d.Rule, c.want, c.rule)
		}
	}
	strict := Policy{Default: Deny, Rules: []Rule{{Name: "only-readme", Hosts: []HostPattern{gh}, Paths: []string{"/repos/acme/Readme"}, Action: Allow}}}
	for _, pth := range []string{"/repos/acme/readme", "/repos/acme/Readme/", "/repos/acme/Readme;x"} {
		if d := strict.Decide(req("GET", pth)); d.Action != Deny {
			t.Errorf("%s: an allow rule matched another spelling", pth)
		}
	}
}

func TestLoosen(t *testing.T) {
	for in, want := range map[string]string{
		"/":              "/",
		"/A/B/":          "/a/b",
		"/a;x/b;y=1;z/":  "/a/b",
		"/a/**":          "/a/**",
		"/a/b;":          "/a/b",
		"/\u212a":        "/k", // Kelvin sign lowers to k: stricter, never looser
		"/repos/acme//":  "/repos/acme",
		"/repos/[A-Z]*/": "/repos/[a-z]*",
	} {
		if got := Loosen(in); got != want {
			t.Errorf("Loosen(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidMethod(t *testing.T) {
	for _, m := range []string{"GET", "DELETE", "PROPFIND", "MKCOL"} {
		if !ValidMethod(m) {
			t.Errorf("%s refused", m)
		}
	}
	for _, m := range []string{"", "delete", "Delete", "GET ", "M-SEARCH", "DELETE\x00", "ABCDEFGHIJKLMNOPQRSTU"} {
		if ValidMethod(m) {
			t.Errorf("%q accepted", m)
		}
	}
}

func TestEncodedSlashOnly(t *testing.T) {
	for _, c := range []struct {
		raw  string
		want bool
	}{
		{"/@google%2fgemini-cli", true},
		{"/@types%2Fnode", true},
		{"/@google%2fgemini-cli/-/gemini-cli-1.0.0.tgz", true},
		{"/plain", false},        // nothing encoded: not this case
		{"/a%2f..%2fb", false},   // a dot segment once decoded
		{"/a/..%2fb", false},     // same
		{"/a%252fb", false},      // double encoding
		{"/a%2f%2e%2e/b", false}, // encoded dots
		{"/a%5cb%2fc", false},    // encoded backslash
		{"/a%2f/b", false},       // empty segment once decoded
		{"/a%2f%00b", false},     // NUL
		{"/a/../b%2fc", false},   // dot segment as sent
	} {
		d, err := url.PathUnescape(c.raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := EncodedSlashOnly(d, c.raw); got != c.want {
			t.Errorf("%s: %v, want %v", c.raw, got, c.want)
		}
	}
}

func TestPathFree(t *testing.T) {
	p := &Policy{Default: Deny, Rules: []Rule{
		{Name: "a", Hosts: mustHosts(t, "a.test"), Paths: []string{"/x/**"}, Action: Deny},
		{Name: "b", Hosts: mustHosts(t, "a.test", "b.test"), Action: Allow},
		{Name: "c", Hosts: mustHosts(t, "*"), Agents: []string{"other"}, Paths: []string{"/y"}, Action: Allow},
	}}
	if p.PathFree("agent", "a.test", 443) {
		t.Error("a.test has a path rule")
	}
	if !p.PathFree("agent", "b.test", 443) {
		t.Error("b.test has no path rule for this agent")
	}
	if p.PathFree("other", "b.test", 443) {
		t.Error("rule c looks at the path for agent other")
	}
}

func mustHosts(t *testing.T, raw ...string) []HostPattern {
	t.Helper()
	var out []HostPattern
	for _, r := range raw {
		hp, err := ParseHostPattern(r)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, hp)
	}
	return out
}
