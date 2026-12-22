// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// keyShapes are values that are keys whatever the variable is called.
var keyShapes = regexp.MustCompile(`^(` + strings.Join([]string{
	`sk-[A-Za-z0-9_-]{20,}`,                           // OpenAI, Anthropic, OpenRouter
	`(gh[pousr]_|github_pat_)[A-Za-z0-9_]{20,}`,       // GitHub
	`glpat-[A-Za-z0-9_.-]{16,}`,                       // GitLab
	`xai-[A-Za-z0-9_-]{20,}`,                          // xAI
	`(xox[a-z]|xapp)-[A-Za-z0-9-]{10,}`,               // Slack
	`(AKIA|ASIA)[A-Z0-9]{16}`,                         // AWS
	`AIza[A-Za-z0-9_-]{30,}`,                          // Google
	`(sk|rk)_live_[A-Za-z0-9]{16,}`,                   // Stripe
	`(hf|npm)_[A-Za-z0-9]{20,}`,                       // Hugging Face, npm
	`pypi-[A-Za-z0-9_-]{20,}`,                         // PyPI
	`eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[\w-]*`,       // JWT
	`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*`,       // PEM
	`\{[\s\S]*"private_key"\s*:\s*"-----BEGIN[\s\S]*`, // Google service account
}, "|") + `)$`)

// keyNames are variable names that usually hold a credential.
var keyNames = regexp.MustCompile(`(?i)(^|_)(API_?KEY|ACCESS_?KEY|SECRET_?KEY|PRIVATE_?KEY|AUTH_?KEY|TOKEN|PAT|SECRET|PASSWORD|PASSWD|CREDENTIALS?)$`)

var (
	plainEnvName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)
	digitsOnly   = regexp.MustCompile(`^[0-9.:-]+$`)
	windowsPath  = regexp.MustCompile(`^[A-Za-z]:[\\/]`)
)

// agentOwnVars are variables an agent sets for its own child processes. They
// open nothing outside the agent, and the user did not put them there.
var agentOwnVars = map[string]bool{
	"CLAUDE_CODE_MESSAGING_TOKEN": true, // Claude Code's local message socket
}

// realKeyVars returns the names of variables that look like they hold a real
// credential instead of a placeholder. It returns names only: no caller gets
// a value, a length or a part of one. known holds the placeholders the
// gateway said this session may use.
func realKeyVars(environ []string, known map[string]bool) []string {
	seen := map[string]bool{}
	var out []string
	for _, kv := range environ {
		k, v, ok := strings.Cut(kv, "=")
		v = strings.TrimSpace(v)
		if !ok || k == "" || agentOwnVars[k] || proxyVar(k) || !looksReal(k, v, known) {
			continue
		}
		if !plainEnvName.MatchString(k) {
			k = "(a variable with an unusual name)"
		}
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func looksReal(name, v string, known map[string]bool) bool {
	lower := strings.ToLower(v)
	switch {
	case known[v], strings.HasPrefix(v, "kcp_"), strings.Contains(lower, "kryptcode"):
		return false // a placeholder
	case keyShapes.MatchString(v):
		return true
	case strings.Contains(v, "://"):
		return urlHasPassword(v, known)
	case !keyNames.MatchString(name), len(v) < 12, strings.ContainsAny(v, " \t\r\n"):
		return false
	case v[0] == '/', v[0] == '~', v[0] == '.', v[0] == '$', windowsPath.MatchString(v), digitsOnly.MatchString(v):
		return false // a path, a reference or a number
	}
	return true
}

func urlHasPassword(v string, known map[string]bool) bool {
	u, err := url.Parse(v)
	if err != nil || u.User == nil {
		return false
	}
	pw, ok := u.User.Password()
	if !ok || pw == "" || known[pw] || strings.HasPrefix(pw, "kcp_") {
		return false
	}
	return u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" && u.Hostname() != "::1"
}

// proxyVar reports whether name is a proxy setting: under kryptcode exec it
// holds the agent's own gateway token, which is meant to be there.
func proxyVar(name string) bool {
	return strings.HasSuffix(strings.ToLower(name), "_proxy") || bypassVars[strings.ToLower(name)]
}
