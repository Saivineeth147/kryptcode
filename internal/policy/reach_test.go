// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package policy

import "testing"

func TestReach(t *testing.T) {
	for want, patterns := range map[Reach][]string{
		Anyone: {
			"*", "*:443", "*.com", "*.COM", "*.com.", "*.com:443", "*.io", "*.co.uk", "*.co.uk.:8443", "*.com.au", "*.gov.br", "*.dev", "*.nosuchtld",
			"*.1", "*.0.0.1", "*.168.1.5", "*.xn--p1ai", "*.ck", "*.anything.ck", "*.kobe.jp",
		},
		Shared: {
			"*.github.io", "*.vercel.app", "*.VERCEL.app.", "*.herokuapp.com", "*.workers.dev", "*.pages.dev", "*.web.app", "*.s3.amazonaws.com",
			"*.execute-api.us-east-1.amazonaws.com", "*.amazonaws.com", "*.us-east-1.amazonaws.com", "*.cloudfront.net", "*.windows.net", "*.core.windows.net",
		},
		OneOwner: {
			"example.com", "com", "*.example.com", "*.example.co.uk", "*.chatgpt.com", "*.githubcopilot.com", "*.opencode.ai", "*.atlassian.net", "*.openai.com",
			"*.www.ck", "*.city.kobe.jp", "*.internal", "*.corp:8443", "*.local", "*.svc.cluster.local", "*.me.github.io", "10.0.0.1", "[::1]:8443", "*.id.me", "*.googleapis.com",
		},
	} {
		for _, p := range patterns {
			hp, err := ParseHostPattern(p)
			if err != nil {
				t.Errorf("%s: %v", p, err)
			} else if got := hp.Reach(); got != want {
				t.Errorf("%s: reach %d, want %d", p, got, want)
			}
		}
	}
	if n := len(loadSuffixes().exact); n < 7000 {
		t.Errorf("only %d suffixes", n)
	}
	for _, p := range []string{"*.", "*..com", "**.com", "*com", "*.c*m", "a.*.com", "*.\uff43om", "*.com\u3002"} {
		if _, err := ParseHostPattern(p); err == nil {
			t.Errorf("%s was accepted", p)
		}
	}
}
