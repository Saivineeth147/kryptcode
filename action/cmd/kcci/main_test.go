// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/Saivineeth147/kryptcode/internal/config"
	"github.com/Saivineeth147/kryptcode/internal/graphql"
	"github.com/Saivineeth147/kryptcode/internal/policy"
)

// loadGenerated writes a generated config with real secret files and
// loads it the way kryptcode run does.
func loadGenerated(t *testing.T, write bool, allow ...string) *config.Config {
	t.Helper()
	return loadGeneratedWith(t, write, false, allow...)
}

func loadGeneratedWith(t *testing.T, write, downloads bool, allow ...string) *config.Config {
	t.Helper()
	dir := t.TempDir()
	for name, v := range map[string]string{"gh": "ghp_realtoken0123456789", "an": "sk-ant-real-0123456789", "oa": "sk-real-openai-0123456789", "ge": "AIzaRealGemini0123456789"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "agent.token"), []byte("0123456789abcdef0123456789abcdef"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := BuildConfig(ConfigOptions{
		Repo: "octo/demo", Port: 8787, Home: dir, GitHubFile: filepath.Join(dir, "gh"), GitHubWrite: write,
		AnthropicFile: filepath.Join(dir, "an"), AnthropicHost: "api.anthropic.com",
		OpenAIFile: filepath.Join(dir, "oa"), OpenAIHost: "api.openai.com",
		GeminiFile: filepath.Join(dir, "ge"), GeminiHost: "generativelanguage.googleapis.com",
		AllowHosts: allow, GitHubDownloads: downloads,
	})
	if err != nil {
		t.Fatal(err)
	}
	b, err := yaml.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "kryptcode.yaml")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(p, func(string) string { return "" })
	if err != nil {
		t.Fatalf("generated config does not load: %v\n%s", err, b)
	}
	return cfg
}

func decide(c *config.Config, method, host, path string) policy.Action {
	return c.Policy.Decide(policy.Request{Agent: "agent", Method: method, Host: host, Port: 443, Path: path}).Action
}

func TestGitHubRules(t *testing.T) {
	ro := loadGenerated(t, false)
	rw := loadGenerated(t, true, "registry.npmjs.org")
	cases := []struct {
		method, host, path string
		read, write        policy.Action
	}{
		{"GET", "api.github.com", "/repos/octo/demo", policy.Allow, policy.Allow},
		{"GET", "api.github.com", "/repos/octo/demo/issues/1", policy.Allow, policy.Allow},
		{"POST", "api.github.com", "/repos/octo/demo/issues/1/comments", policy.Deny, policy.Allow},
		{"POST", "api.github.com", "/repos/octo/demo/pulls", policy.Deny, policy.Allow},
		{"PUT", "api.github.com", "/repos/octo/demo/contents/src/a.go", policy.Deny, policy.Allow},
		{"POST", "api.github.com", "/graphql", policy.Allow, policy.Allow},
		// other repositories, whatever the token could do
		{"GET", "api.github.com", "/repos/octo/other", policy.Deny, policy.Deny},
		{"POST", "api.github.com", "/repos/octo/other/issues", policy.Deny, policy.Deny},
		{"GET", "api.github.com", "/user/repos", policy.Deny, policy.Deny},
		{"GET", "api.github.com", "/users/octocat", policy.Allow, policy.Allow},
		{"GET", "api.github.com", "/user", policy.Allow, policy.Allow},
		{"GET", "api.github.com", "/users/octocat/repos", policy.Deny, policy.Deny},
		{"PATCH", "api.github.com", "/user", policy.Deny, policy.Deny},
		{"GET", "api.github.com", "/repos/octo/demo-other", policy.Deny, policy.Deny},
		// always refused
		{"DELETE", "api.github.com", "/repos/octo/demo/issues/comments/1", policy.Deny, policy.Deny},
		{"DELETE", "api.github.com", "/repos/octo/demo", policy.Deny, policy.Deny},
		{"PATCH", "api.github.com", "/repos/octo/demo", policy.Deny, policy.Deny},
		{"PUT", "api.github.com", "/repos/octo/demo/actions/secrets/X", policy.Deny, policy.Deny},
		{"POST", "api.github.com", "/repos/octo/demo/actions/workflows/ci.yml/dispatches", policy.Deny, policy.Deny},
		{"POST", "api.github.com", "/repos/octo/demo/dispatches", policy.Deny, policy.Deny},
		{"PUT", "api.github.com", "/repos/octo/demo/pulls/3/merge", policy.Deny, policy.Deny},
		{"PUT", "api.github.com", "/repos/octo/demo/branches/main/protection", policy.Deny, policy.Deny},
		{"PATCH", "api.github.com", "/repos/octo/demo/git/refs/heads/main", policy.Deny, policy.Deny},
		{"POST", "api.github.com", "/repos/octo/demo/git/refs", policy.Deny, policy.Deny},
		{"POST", "api.github.com", "/repos/octo/demo/releases", policy.Deny, policy.Deny},
		{"POST", "api.github.com", "/repos/octo/demo/statuses/abc", policy.Deny, policy.Deny},
		{"POST", "api.github.com", "/repos/octo/demo/check-runs", policy.Deny, policy.Deny},
		{"PUT", "api.github.com", "/repos/octo/demo/contents/.github/workflows/x.yml", policy.Deny, policy.Deny},
		{"PUT", "api.github.com", "/repos/octo/demo/collaborators/eve", policy.Deny, policy.Deny},
		{"POST", "api.github.com", "/repos/octo/demo/hooks", policy.Deny, policy.Deny},
		{"POST", "api.github.com", "/repos/octo/demo/keys", policy.Deny, policy.Deny},
		{"POST", "api.github.com", "/repos/octo/demo/forks", policy.Deny, policy.Deny},
		{"PATCH", "api.github.com", "/repos/octo/demo/", policy.Deny, policy.Deny},
		{"PUT", "api.github.com", "/repos/octo/demo/topics", policy.Deny, policy.Deny},
		{"PUT", "api.github.com", "/repos/octo/demo/topics/", policy.Deny, policy.Deny},
		{"PUT", "api.github.com", "/repos/octo/demo/interaction-limits", policy.Deny, policy.Deny},
		{"PUT", "api.github.com", "/repos/octo/demo/subscription", policy.Deny, policy.Deny},
		{"PUT", "api.github.com", "/repos/octo/demo/import", policy.Deny, policy.Deny},
		{"PATCH", "api.github.com", "/repos/octo/demo/import/lfs", policy.Deny, policy.Deny},
		{"PUT", "api.github.com", "/repos/octo/demo/automated-security-fixes", policy.Deny, policy.Deny},
		{"PUT", "api.github.com", "/repos/octo/demo/vulnerability-alerts", policy.Deny, policy.Deny},
		{"PUT", "api.github.com", "/repos/octo/demo/private-vulnerability-reporting", policy.Deny, policy.Deny},
		{"PUT", "api.github.com", "/repos/octo/demo/immutable-releases", policy.Deny, policy.Deny},
		{"PUT", "api.github.com", "/repos/octo/demo/lfs", policy.Deny, policy.Deny},
		{"POST", "api.github.com", "/repos/octo/demo/security-advisories", policy.Deny, policy.Deny},
		{"PATCH", "api.github.com", "/repos/octo/demo/security-advisories/GHSA-x", policy.Deny, policy.Deny},
		{"POST", "api.github.com", "/repos/octo/demo/tags/protection", policy.Deny, policy.Deny},
		{"POST", "api.github.com", "/repos/octo/demo/merge-upstream", policy.Deny, policy.Deny},
		{"POST", "api.github.com", "/repos/octo/demo/pages", policy.Deny, policy.Deny},
		{"POST", "api.github.com", "/repos/octo/demo/autolinks", policy.Deny, policy.Deny},
		{"POST", "api.github.com", "/repos/octo/demo/rulesets", policy.Deny, policy.Deny},
		{"POST", "api.github.com", "/repos/octo/demo/attestations", policy.Deny, policy.Deny},
		{"POST", "api.github.com", "/repos/octo/demo/pulls/3/codespaces", policy.Deny, policy.Deny},
		// ordinary work on issues, pull requests and files stays possible
		{"POST", "api.github.com", "/repos/octo/demo/labels", policy.Deny, policy.Allow},
		{"POST", "api.github.com", "/repos/octo/demo/milestones", policy.Deny, policy.Allow},
		{"PUT", "api.github.com", "/repos/octo/demo/issues/1/lock", policy.Deny, policy.Allow},
		{"POST", "api.github.com", "/repos/octo/demo/pulls/3/reviews", policy.Deny, policy.Allow},
		{"POST", "api.github.com", "/repos/octo/demo/git/commits", policy.Deny, policy.Allow},
		{"POST", "api.github.com", "/repos/octo/demo/comments/1/reactions", policy.Deny, policy.Allow},
		// reads of the same areas are allowed: names of secrets, not values
		{"GET", "api.github.com", "/repos/octo/demo/actions/secrets", policy.Allow, policy.Allow},
		// deny rules also catch other letter case
		{"PUT", "api.github.com", "/repos/octo/demo/Actions/secrets/X", policy.Deny, policy.Deny},
		// git over HTTPS
		{"GET", "github.com", "/octo/demo.git/info/refs", policy.Allow, policy.Allow},
		{"POST", "github.com", "/octo/demo.git/git-upload-pack", policy.Allow, policy.Allow},
		{"POST", "github.com", "/octo/demo.git/git-receive-pack", policy.Deny, policy.Allow},
		{"POST", "github.com", "/octo/demo/git-receive-pack", policy.Deny, policy.Allow},
		{"POST", "github.com", "/octo/other.git/git-receive-pack", policy.Deny, policy.Deny},
		{"GET", "github.com", "/octo/other.git/info/refs", policy.Deny, policy.Deny},
		{"GET", "github.com", "/login", policy.Deny, policy.Deny},
		// models and extra hosts
		{"POST", "api.anthropic.com", "/v1/messages", policy.Allow, policy.Allow},
		{"POST", "api.openai.com", "/v1/responses", policy.Allow, policy.Allow},
		{"POST", "generativelanguage.googleapis.com", "/v1beta/models/x:generateContent", policy.Allow, policy.Allow},
		{"GET", "registry.npmjs.org", "/left-pad", policy.Deny, policy.Allow},
		{"PUT", "registry.npmjs.org", "/left-pad", policy.Deny, policy.Deny},
		{"GET", "huggingface.co", "/api/models", policy.Deny, policy.Deny},
		{"GET", "uploads.github.com", "/", policy.Deny, policy.Deny},
	}
	for _, tc := range cases {
		if got := decide(ro, tc.method, tc.host, tc.path); got != tc.read {
			t.Errorf("read-only: %s %s%s = %v, want %v", tc.method, tc.host, tc.path, got, tc.read)
		}
		if got := decide(rw, tc.method, tc.host, tc.path); got != tc.write {
			t.Errorf("github-write: %s %s%s = %v, want %v", tc.method, tc.host, tc.path, got, tc.write)
		}
	}
}

func TestGitHubDownloads(t *testing.T) {
	off := loadGenerated(t, false)
	on := loadGeneratedWith(t, false, true)
	cases := []struct {
		method, host, path string
		off, on            policy.Action
	}{
		{"GET", "github.com", "/oven-sh/bun/releases/download/bun-v1.4.4/bun-linux-x64.zip", policy.Deny, policy.Allow},
		{"HEAD", "github.com", "/oven-sh/bun/releases/download/v1/x", policy.Deny, policy.Allow},
		{"POST", "github.com", "/oven-sh/bun/releases/download/v1/x", policy.Deny, policy.Deny},
		{"GET", "github.com", "/oven-sh/bun/releases", policy.Deny, policy.Deny},
		{"GET", "github.com", "/oven-sh/bun.git/info/refs", policy.Deny, policy.Deny},
		{"GET", "release-assets.githubusercontent.com", "/github-production-release-asset/1", policy.Deny, policy.Allow},
		{"PUT", "release-assets.githubusercontent.com", "/x", policy.Deny, policy.Deny},
		{"GET", "objects.githubusercontent.com", "/x", policy.Deny, policy.Allow},
		{"DELETE", "github.com", "/octo/demo/releases/download/v1/x", policy.Deny, policy.Deny},
	}
	for _, tc := range cases {
		if got := decide(off, tc.method, tc.host, tc.path); got != tc.off {
			t.Errorf("off: %s %s%s = %v, want %v", tc.method, tc.host, tc.path, got, tc.off)
		}
		if got := decide(on, tc.method, tc.host, tc.path); got != tc.on {
			t.Errorf("on: %s %s%s = %v, want %v", tc.method, tc.host, tc.path, got, tc.on)
		}
	}
}

func TestSecretsBoundToTheirHosts(t *testing.T) {
	c := loadGenerated(t, true)
	want := map[string][]string{
		"github":    {"api.github.com", "github.com"},
		"anthropic": {"api.anthropic.com"},
		"openai":    {"api.openai.com"},
		"gemini":    {"generativelanguage.googleapis.com"},
	}
	for _, s := range c.Secrets.List() {
		hosts := want[s.Name]
		if len(s.Hosts) != len(hosts) {
			t.Errorf("%s: %d hosts, want %v", s.Name, len(s.Hosts), hosts)
		}
		if s.In["body"] || s.In["query"] || s.In["path"] {
			t.Errorf("%s may be swapped outside headers: %v", s.Name, s.In)
		}
		if s.Placeholder == "" || strings.Contains(string(s.Value), s.Placeholder) {
			t.Errorf("%s: bad placeholder %q", s.Name, s.Placeholder)
		}
	}
	if !c.RequireAgentAuth || c.DenyUnbound {
		t.Errorf("want agent auth on and unbound placeholders passed")
	}
}

func TestBuildConfigRejects(t *testing.T) {
	dir := t.TempDir() // an absolute path on every system
	base := ConfigOptions{Repo: "octo/demo", Port: 8787, Home: dir, GitHubFile: filepath.Join(dir, "x"), AnthropicHost: "api.anthropic.com", OpenAIHost: "api.openai.com", GeminiHost: "g.example.com"}
	bad := []func(o *ConfigOptions){
		func(o *ConfigOptions) { o.Repo = "octo" },
		func(o *ConfigOptions) { o.Repo = "octo/demo/x" },
		func(o *ConfigOptions) { o.Repo = "../demo" },
		func(o *ConfigOptions) { o.Repo = "octo/.." },
		func(o *ConfigOptions) { o.Repo = "octo/de mo" },
		func(o *ConfigOptions) { o.Port = 80 },
		func(o *ConfigOptions) { o.Home = "relative" },
		func(o *ConfigOptions) { o.AllowHosts = []string{"*.example.com"} },
		func(o *ConfigOptions) { o.AllowHosts = []string{"https://example.com"} },
		func(o *ConfigOptions) { o.AllowHosts = []string{"example.com/path"} },
		func(o *ConfigOptions) { o.AllowHosts = []string{"github.com"} },
		func(o *ConfigOptions) { o.AllowHosts = []string{"API.GITHUB.COM:443"} },
		func(o *ConfigOptions) { o.AnthropicHost = "evil.com\nrules: []" },
		func(o *ConfigOptions) { o.GitHubFile = "" },
	}
	for i, f := range bad {
		o := base
		f(&o)
		if _, err := BuildConfig(o); err == nil {
			t.Errorf("case %d: accepted %+v", i, o)
		}
	}
	if _, err := BuildConfig(base); err != nil {
		t.Errorf("base rejected: %v", err)
	}
}

func TestParseHostList(t *testing.T) {
	got := ParseHostList("registry.npmjs.org, pypi.org\n# comment\n\n files.pythonhosted.org # x\n")
	want := []string{"registry.npmjs.org", "pypi.org", "files.pythonhosted.org"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("got %v want %v", got, want)
	}
}

func TestScrubGit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the action runs on Linux runners only")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	ws, tmp := t.TempDir(), t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = ws
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	tok := "ghs_realtoken0123456789abcdef"
	hdr := "AUTHORIZATION: basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+tok))
	run("init", "-q")
	run("config", "http.https://github.com/.extraheader", hdr)
	run("remote", "add", "origin", "https://x-access-token:"+tok+"@github.com/octo/demo")
	// checkout v5 and later: an included file under RUNNER_TEMP
	inc := filepath.Join(tmp, "git-credentials-1234.config")
	if err := os.WriteFile(inc, []byte("[http \"https://github.com/\"]\n\textraheader = "+hdr+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("config", "includeIf.gitdir:"+ws+"/.git.path", inc)
	// a submodule config
	sub := filepath.Join(ws, ".git", "modules", "lib")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "config"), []byte("[http \"https://github.com/\"]\n\textraheader = "+hdr+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// unrelated include must stay
	keep := filepath.Join(tmp, "other.config")
	if err := os.WriteFile(keep, []byte("[core]\n\tautocrlf = false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("config", "include.path", keep)

	if err := cmdScrubGit([]string{"--workspace", ws, "--runner-temp", tmp}); err != nil {
		t.Fatal(err)
	}
	var all []byte
	_ = filepath.Walk(filepath.Join(ws, ".git"), func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			b, _ := os.ReadFile(p)
			all = append(all, b...)
		}
		return nil
	})
	for _, n := range Needles([]string{"github"}, []string{tok}) {
		if bytes.Contains(all, n.From) {
			t.Fatalf("token form %q still in .git", n.From)
		}
	}
	if _, err := os.Stat(inc); !os.IsNotExist(err) {
		t.Errorf("credentials include file not removed")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Errorf("unrelated include removed")
	}
	if !bytes.Contains(all, []byte("https://github.com/octo/demo")) {
		t.Errorf("remote URL lost")
	}
}

func TestScan(t *testing.T) {
	dir := t.TempDir()
	key := "sk-ant-real-0123456789abcdef"
	files := map[string]string{
		"clean.txt":  "nothing here " + PlaceholderAnthropic,
		"raw.txt":    "key=" + key,
		"b64.txt":    base64.StdEncoding.EncodeToString([]byte("x-access-token:" + key)),
		"split.txt":  strings.Repeat("a", 1<<20-5) + key, // across the read boundary
		"escape.txt": `{"k":"` + strings.ReplaceAll(key, "-", `\u002d`) + `"}`,
	}
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out bytes.Buffer
	found, err := cmdScan([]string{dir}, strings.NewReader("anthropic="+key+"\n"), &out)
	if err != nil {
		t.Fatal(err)
	}
	if !found {
		t.Fatalf("nothing found:\n%s", out.String())
	}
	for _, n := range []string{"raw.txt", "b64.txt", "split.txt"} {
		if !strings.Contains(out.String(), n) {
			t.Errorf("%s not reported:\n%s", n, out.String())
		}
	}
	if strings.Contains(out.String(), "clean.txt") {
		t.Errorf("clean file reported")
	}
	if strings.Contains(out.String(), key) {
		t.Fatalf("scan output contains the secret")
	}
}

// verify.sh refuses to go on unless the last line says "scan complete".
func TestScanSaysWhatItDidNotRead(t *testing.T) {
	dir := t.TempDir()
	key := "sk-ant-real-0123456789abcdef"
	big := filepath.Join(dir, "big.bin")
	if err := os.WriteFile(big, []byte(key), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(big, 2<<20); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (bool, string) {
		t.Helper()
		var out bytes.Buffer
		found, err := cmdScan(append(args, dir), strings.NewReader("anthropic="+key+"\n"), &out)
		if err != nil {
			t.Fatal(err)
		}
		return found, out.String()
	}
	if found, out := run("--max-file-mb", "1"); found || !strings.HasPrefix(out, "scan complete") || !strings.Contains(out, "1 over 1 MB not read") {
		t.Fatalf("large file: found %v, %s", found, out)
	}
	if found, out := run("--timeout", "-1s"); found || strings.Contains(out, "scan complete") || !strings.Contains(out, "INCOMPLETE") {
		t.Fatalf("out of time: found %v, %s", found, out)
	}
	if found, out := run(); !found || !strings.Contains(out, "scan complete") {
		t.Fatalf("found %v, %s", found, out)
	}
}

func gqlCheck(t *testing.T, c *config.Config, body string) string {
	t.Helper()
	g := c.GraphQLFor("api.github.com", 443, "/graphql")
	if g == nil {
		t.Fatal("no GraphQL guard on api.github.com/graphql")
	}
	ops, err := graphql.ParseRequest("POST", "application/json", "", []byte(body))
	if err != nil {
		return "unreadable"
	}
	reason, _ := g.Check(ops)
	return reason
}

func TestGitHubGraphQL(t *testing.T) {
	ro := loadGenerated(t, false)
	rw := loadGenerated(t, true)
	q := func(doc string) string { b, _ := json.Marshal(map[string]string{"query": doc}); return string(b) }
	cases := []struct {
		doc         string
		read, write bool
	}{
		{`{ repository(owner: "octo", name: "demo") { pullRequest(number: 1) { title } } }`, true, true},
		{`query { viewer { login } }`, true, true},
		{`mutation { addComment(input: {subjectId: "x", body: "y"}) { clientMutationId } }`, false, true},
		{`mutation { addPullRequestReview(input: {}) { clientMutationId } }`, false, true},
		{`mutation { mergePullRequest(input: {}) { clientMutationId } }`, false, false},
		{`mutation { enablePullRequestAutoMerge(input: {}) { clientMutationId } }`, false, false},
		{`mutation { updateRef(input: {force: true}) { clientMutationId } }`, false, false},
		{`mutation { updateRefs(input: {}) { clientMutationId } }`, false, false},
		{`mutation { deleteRef(input: {}) { clientMutationId } }`, false, false},
		{`mutation { createRef(input: {}) { clientMutationId } }`, false, false},
		{`mutation { createCommitOnBranch(input: {}) { clientMutationId } }`, false, false},
		{`mutation { updateBranchProtectionRule(input: {}) { clientMutationId } }`, false, false},
		{`mutation { deleteBranchProtectionRule(input: {}) { clientMutationId } }`, false, false},
		{`mutation { createRepositoryRuleset(input: {}) { clientMutationId } }`, false, false},
		{`mutation { updateRepository(input: {}) { clientMutationId } }`, false, false},
		{`mutation { deleteIssue(input: {}) { clientMutationId } }`, false, false},
		{`mutation { addComment(input: {}) { x } m: mergePullRequest(input: {}) { x } }`, false, false},
		{`mutation { addComment: mergePullRequest(input: {}) { x } }`, false, false},
		{`mutation { ...F } fragment F on Mutation { mergePullRequest(input: {}) { x } }`, false, false},
		{`subscription { x }`, false, false},
	}
	for _, c := range cases {
		if got := gqlCheck(t, ro, q(c.doc)) == ""; got != c.read {
			t.Errorf("read: %s: allowed=%v", c.doc, got)
		}
		if got := gqlCheck(t, rw, q(c.doc)) == ""; got != c.write {
			t.Errorf("write: %s: allowed=%v", c.doc, got)
		}
	}
	if got := gqlCheck(t, rw, `{"extensions":{"persistedQuery":{"sha256Hash":"x"}}}`); got != "unreadable" {
		t.Errorf("persisted query: %q", got)
	}
	for _, m := range GraphQLWriteMutations {
		for _, bad := range []string{"merge", "ref", "delete", "protection", "ruleset", "commit", "release", "deploy"} {
			if strings.Contains(strings.ToLower(m), bad) {
				t.Errorf("write mutation %s looks dangerous (%s)", m, bad)
			}
		}
	}
}

func TestGitHubTokenPaths(t *testing.T) {
	c := loadGeneratedWith(t, true, true)
	cases := []struct {
		host, path string
		token      bool
	}{
		{"api.github.com", "/repos/octo/demo", true},
		{"api.github.com", "/repos/octo/demo/pulls/1", true},
		{"api.github.com", "/graphql", true},
		{"api.github.com", "/user", true},
		{"api.github.com", "/users/someone", true},
		{"github.com", "/octo/demo.git/info/refs", true},
		{"github.com", "/octo/demo/git-receive-pack", true},
		{"github.com", "/octo/demo/releases/download/v1/a.tgz", true},
		{"github.com", "/other/private/releases/download/v1/a.tgz", false},
		{"github.com", "/octo/demo-fork/releases/download/v1/a.tgz", false},
		{"github.com", "/Octo/Demo/releases/download/v1/a.tgz", false},
		{"api.github.com", "/repos/other/private", false},
		{"api.github.com", "/repos/octo/demo2", false},
		{"api.github.com", "/orgs/octo", false},
		{"api.github.com", "/users/someone/repos", false},
		{"release-assets.githubusercontent.com", "/github-production-release-asset/1", false},
		{"objects.githubusercontent.com", "/x", false},
	}
	for _, tc := range cases {
		got := c.Secrets.BoundToHost("agent", tc.host, 443, tc.path)["github"]
		if got != tc.token {
			t.Errorf("%s%s: token sent=%v, want %v", tc.host, tc.path, got, tc.token)
		}
	}
}
