// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Command kcci is the helper the KryptCode GitHub Action uses on the runner:
// it writes the gateway config for CI, removes the credentials
// actions/checkout leaves in .git, and searches files and processes for
// copies of real secrets. It is not part of the kryptcode binary.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Saivineeth147/kryptcode/internal/secrets"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: kcci config|scrub-git|scan|placeholders [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "config":
		err = cmdConfig(os.Args[2:], os.Stdout)
	case "placeholders":
		err = cmdPlaceholders(os.Stdout)
	case "scrub-git":
		err = cmdScrubGit(os.Args[2:])
	case "scan":
		var found bool
		found, err = cmdScan(os.Args[2:], os.Stdin, os.Stdout)
		if err == nil && found {
			os.Exit(3)
		}
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "kcci:", err)
		os.Exit(1)
	}
}

// Placeholders the agent gets. They keep each provider's prefix so clients
// that check the format accept them, and none contains another.
const (
	PlaceholderGitHub    = "ghs_KryptCodePlaceholderGitHubToken0000"
	PlaceholderAnthropic = "sk-ant-kryptcode-anthropic"
	PlaceholderOpenAI    = "sk-kryptcode-openai"
	PlaceholderGemini    = "AIzaKryptCodePlaceholderGeminiKey000000" //nolint:gosec // a placeholder, not a key
)

func cmdPlaceholders(w io.Writer) error {
	_, err := fmt.Fprintf(w, "github=%s\nanthropic=%s\nopenai=%s\ngemini=%s\n",
		PlaceholderGitHub, PlaceholderAnthropic, PlaceholderOpenAI, PlaceholderGemini)
	return err
}

// ---- config ----

type cfgFile struct {
	Listen             string      `yaml:"listen"`
	Home               string      `yaml:"home"`
	AuditLog           string      `yaml:"audit_log"`
	Default            string      `yaml:"default"`
	RequireAgentAuth   bool        `yaml:"require_agent_auth"`
	UnboundPlaceholder string      `yaml:"unbound_placeholder"`
	Agents             []agentFile `yaml:"agents"`
	Secrets            []secFile   `yaml:"secrets"`
	Rules              []ruleFile  `yaml:"rules"`
	GraphQL            []gqlFile   `yaml:"graphql,omitempty"`
}

type gqlFile struct {
	Name      string   `yaml:"name"`
	Hosts     []string `yaml:"hosts"`
	Paths     []string `yaml:"paths"`
	Mutations []string `yaml:"mutations,omitempty"`
}

type agentFile struct {
	Name      string `yaml:"name"`
	TokenFile string `yaml:"token_file"`
}

type secFile struct {
	Name        string   `yaml:"name"`
	Placeholder string   `yaml:"placeholder"`
	FromFile    string   `yaml:"from_file"`
	Hosts       []string `yaml:"hosts"`
	ExportAs    []string `yaml:"export_as"`
	Headers     []string `yaml:"headers,omitempty"`
	Paths       []string `yaml:"paths,omitempty"`
}

type ruleFile struct {
	Name    string   `yaml:"name"`
	Hosts   []string `yaml:"hosts"`
	Paths   []string `yaml:"paths,omitempty"`
	Methods []string `yaml:"methods,omitempty"`
	Action  string   `yaml:"action"`
}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

var (
	repoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$`)
	// A host name or IP with an optional port. No wildcards: allow-hosts
	// names exact hosts.
	hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*(:[0-9]{1,5})?$`)
)

// ConfigOptions are the inputs of the generated config.
type ConfigOptions struct {
	Repo        string
	Port        int
	Home        string
	AuditLog    string
	GitHubFile  string
	GitHubWrite bool
	// GitHubDownloads allows reading public release downloads of any
	// repository (setup actions fetch tools this way).
	GitHubDownloads bool
	AnthropicFile   string
	AnthropicHost   string
	OpenAIFile      string
	OpenAIHost      string
	GeminiFile      string
	GeminiHost      string
	AllowHosts      []string
}

func cmdConfig(args []string, w io.Writer) error {
	fl := flag.NewFlagSet("config", flag.ContinueOnError)
	var o ConfigOptions
	var allow multi
	fl.StringVar(&o.Repo, "repo", "", "OWNER/REPO the GitHub token may be used on")
	fl.IntVar(&o.Port, "port", 8787, "gateway port on 127.0.0.1")
	fl.StringVar(&o.Home, "home", "/var/lib/kryptcode", "gateway directory")
	fl.StringVar(&o.AuditLog, "audit-log", "", "audit log path (default HOME/audit.jsonl)")
	fl.StringVar(&o.GitHubFile, "github-token-file", "", "file holding the GitHub token")
	fl.BoolVar(&o.GitHubWrite, "github-write", false, "allow writes to this repository")
	fl.BoolVar(&o.GitHubDownloads, "github-downloads", false, "allow GET of release downloads from any repository")
	fl.StringVar(&o.AnthropicFile, "anthropic-key-file", "", "file holding the Anthropic API key")
	fl.StringVar(&o.AnthropicHost, "anthropic-host", "api.anthropic.com", "host the Anthropic key may go to")
	fl.StringVar(&o.OpenAIFile, "openai-key-file", "", "file holding the OpenAI API key")
	fl.StringVar(&o.OpenAIHost, "openai-host", "api.openai.com", "host the OpenAI key may go to")
	fl.StringVar(&o.GeminiFile, "gemini-key-file", "", "file holding the Gemini API key")
	fl.StringVar(&o.GeminiHost, "gemini-host", "generativelanguage.googleapis.com", "host the Gemini key may go to")
	fl.Var(&allow, "allow-host", "extra host the agent may read from (GET and HEAD); repeatable")
	if err := fl.Parse(args); err != nil {
		return err
	}
	o.AllowHosts = allow
	c, err := BuildConfig(o)
	if err != nil {
		return err
	}
	b, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	_, err = w.Write(append([]byte("# Written by the KryptCode GitHub Action (kcci config).\n"), b...))
	return err
}

// ParseHostList splits an allow-hosts input: one host per line or
// separated by commas or spaces. Blank entries and # comments are skipped.
func ParseHostList(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		out = append(out, strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\r' })...)
	}
	return out
}

// BuildConfig returns the gateway config for one CI job.
func BuildConfig(o ConfigOptions) (*cfgFile, error) {
	if !repoRe.MatchString(o.Repo) || strings.Contains(o.Repo, "..") {
		return nil, fmt.Errorf("repo %q is not OWNER/REPO", o.Repo)
	}
	if o.Port < 1024 || o.Port > 65535 {
		return nil, fmt.Errorf("port %d out of range 1024-65535", o.Port)
	}
	if !filepath.IsAbs(o.Home) {
		return nil, fmt.Errorf("home %q must be an absolute path", o.Home)
	}
	for _, h := range []string{o.AnthropicHost, o.OpenAIHost, o.GeminiHost} {
		if !hostRe.MatchString(h) {
			return nil, fmt.Errorf("host %q is not a host name", h)
		}
	}
	for _, h := range o.AllowHosts {
		if !hostRe.MatchString(h) {
			return nil, fmt.Errorf("allow-hosts: %q is not a host name (no wildcards, schemes or paths)", h)
		}
		if strings.EqualFold(hostOnly(h), "github.com") || strings.EqualFold(hostOnly(h), "api.github.com") {
			return nil, fmt.Errorf("allow-hosts: %q is managed by the action; use github-write", h)
		}
	}
	audit := o.AuditLog
	if audit == "" {
		audit = filepath.Join(o.Home, "audit.jsonl")
	}
	c := &cfgFile{
		Listen:             "127.0.0.1:" + strconv.Itoa(o.Port),
		Home:               filepath.Join(o.Home, "state"),
		AuditLog:           audit,
		Default:            "deny",
		RequireAgentAuth:   true,
		UnboundPlaceholder: "pass", // the agent's conversation carries placeholders to the model API
		Agents:             []agentFile{{Name: "agent", TokenFile: filepath.Join(o.Home, "agent.token")}},
	}

	if o.GitHubFile != "" {
		c.Secrets = append(c.Secrets, secFile{
			Name: "github", Placeholder: PlaceholderGitHub, FromFile: o.GitHubFile,
			Hosts: []string{"api.github.com", "github.com"}, ExportAs: []string{"GITHUB_TOKEN", "GH_TOKEN"},
			Headers: []string{"Authorization"}, Paths: githubTokenPaths(o.Repo),
		})
		c.Rules = append(c.Rules, githubRules(o.Repo, o.GitHubWrite)...)
		g := gqlFile{Name: "github-graphql", Hosts: []string{"api.github.com"}, Paths: []string{"/graphql"}}
		if o.GitHubWrite {
			g.Mutations = GraphQLWriteMutations
		}
		c.GraphQL = append(c.GraphQL, g)
	}
	type model struct {
		name, file, host, ph, header string
		export                       []string
	}
	for _, m := range []model{
		{"anthropic", o.AnthropicFile, o.AnthropicHost, PlaceholderAnthropic, "X-Api-Key", []string{"ANTHROPIC_API_KEY"}},
		{"openai", o.OpenAIFile, o.OpenAIHost, PlaceholderOpenAI, "Authorization", []string{"OPENAI_API_KEY", "CODEX_API_KEY"}},
		{"gemini", o.GeminiFile, o.GeminiHost, PlaceholderGemini, "X-Goog-Api-Key", []string{"GEMINI_API_KEY"}},
	} {
		if m.file == "" {
			continue
		}
		headers := []string{m.header}
		if m.name == "anthropic" {
			// Claude Code sends the key as x-api-key, or as a bearer token
			// when ANTHROPIC_AUTH_TOKEN is used.
			headers = []string{"X-Api-Key", "Authorization"}
		}
		c.Secrets = append(c.Secrets, secFile{
			Name: m.name, Placeholder: m.ph, FromFile: m.file,
			Hosts: []string{m.host}, ExportAs: m.export, Headers: headers,
		})
		c.Rules = append(c.Rules, ruleFile{Name: "model-" + m.name, Hosts: []string{m.host}, Action: "allow"})
	}
	if o.GitHubDownloads {
		c.Rules = append(c.Rules,
			ruleFile{Name: "github-release-downloads", Hosts: []string{"github.com"}, Paths: []string{"/*/*/releases/download/**"}, Methods: []string{"GET", "HEAD"}, Action: "allow"},
			ruleFile{Name: "github-release-assets", Hosts: []string{"release-assets.githubusercontent.com", "objects.githubusercontent.com"}, Methods: []string{"GET", "HEAD"}, Action: "allow"},
		)
	}
	if len(o.AllowHosts) > 0 {
		hs := append([]string(nil), o.AllowHosts...)
		sort.Strings(hs)
		c.Rules = append(c.Rules, ruleFile{Name: "allow-hosts-read", Hosts: hs, Methods: []string{"GET", "HEAD"}, Action: "allow"})
	}
	if len(c.Secrets) == 0 {
		return nil, errors.New("no secrets: give at least one of the GitHub token or a model API key")
	}
	return c, nil
}

func hostOnly(h string) string {
	if i := strings.LastIndexByte(h, ':'); i >= 0 {
		return h[:i]
	}
	return h
}

// githubTokenPaths are the only paths the real GitHub token is sent to:
// this repository's REST API, git and release files, GraphQL, and who
// the caller is. A request anywhere else that carries the placeholder
// gets the placeholder, so a wider token (a personal access token, an
// app token for several repositories) is never sent to another
// repository's release files.
func githubTokenPaths(repo string) []string {
	return []string{
		"/repos/" + repo, "/repos/" + repo + "/**",
		"/graphql", "/user", "/users/*", "/rate_limit", "/meta",
		"/" + repo + ".git/info/refs", "/" + repo + "/info/refs",
		"/" + repo + ".git/git-upload-pack", "/" + repo + "/git-upload-pack",
		"/" + repo + ".git/git-receive-pack", "/" + repo + "/git-receive-pack",
		"/" + repo + "/releases/download/**",
	}
}

// GraphQLWriteMutations are the GitHub GraphQL mutations allowed with
// github-write: comments, reviews, labels, reactions, assignees, and
// opening, editing and closing issues and pull requests. Everything else
// is refused, including merges (mergePullRequest,
// enablePullRequestAutoMerge), refs (createRef, updateRef, updateRefs,
// deleteRef), commits (createCommitOnBranch), branch protection, rulesets,
// releases, deployments, repository settings and deletes. Without
// github-write no mutation is allowed.
var GraphQLWriteMutations = []string{
	"addComment", "updateIssueComment", "minimizeComment", "unminimizeComment",
	"addReaction", "removeReaction",
	"addLabelsToLabelable", "removeLabelsFromLabelable",
	"addAssigneesToAssignable", "removeAssigneesFromAssignable",
	"createIssue", "updateIssue", "closeIssue", "reopenIssue",
	"createPullRequest", "updatePullRequest", "closePullRequest", "reopenPullRequest",
	"markPullRequestReadyForReview", "convertPullRequestToDraft", "requestReviews",
	"addPullRequestReview", "submitPullRequestReview", "updatePullRequestReview",
	"addPullRequestReviewComment", "updatePullRequestReviewComment",
	"addPullRequestReviewThread", "addPullRequestReviewThreadReply",
	"resolveReviewThread", "unresolveReviewThread",
}

// githubRules keeps the GitHub token to one repository. First match wins.
func githubRules(repo string, write bool) []ruleFile {
	r := "/repos/" + repo
	api := []string{"api.github.com"}
	gh := []string{"github.com"}
	writes := []string{"POST", "PUT", "PATCH"}
	rules := []ruleFile{
		{Name: "github-no-delete", Hosts: []string{"api.github.com", "github.com"}, Methods: []string{"DELETE"}, Action: "deny"},
		// Settings, secrets, access and history of the repository itself.
		{Name: "github-repo-settings", Hosts: api, Paths: []string{r}, Methods: writes, Action: "deny"},
		{Name: "github-protected-areas", Hosts: api, Methods: writes, Action: "deny", Paths: []string{
			r + "/actions/**", r + "/hooks/**", r + "/keys/**", r + "/collaborators/**", r + "/invitations/**",
			r + "/environments/**", r + "/rulesets/**", r + "/branches/**", r + "/merges", r + "/pulls/*/merge",
			r + "/transfer", r + "/pages/**", r + "/autolinks/**", r + "/dependabot/**", r + "/codespaces/**",
			r + "/properties/**", r + "/secret-scanning/**", r + "/code-scanning/**", r + "/vulnerability-alerts",
			r + "/private-vulnerability-reporting", r + "/git/refs/**", r + "/git/refs", r + "/actions",
			// Writes that start other workflows or make a change look checked.
			r + "/dispatches", r + "/deployments/**", r + "/deployments", r + "/releases/**", r + "/releases",
			r + "/statuses/**", r + "/check-runs/**", r + "/check-runs", r + "/check-suites/**", r + "/check-suites",
			r + "/forks", r + "/generate", r + "/contents/.github/**",
			r + "/attestations", r + "/dependency-graph/**",
			// More settings, and what the token's owner follows.
			r + "/topics", r + "/interaction-limits", r + "/subscription", r + "/notifications", r + "/tags/protection",
			r + "/automated-security-fixes", r + "/immutable-releases", r + "/lfs", r + "/security-advisories/**",
			r + "/import/**", r + "/merge-upstream", r + "/pulls/*/codespaces",
		}},
		{Name: "github-read", Hosts: api, Paths: []string{r, r + "/**", "/rate_limit", "/meta"}, Methods: []string{"GET", "HEAD"}, Action: "allow"},
		// Who someone is (vendor actions check the actor before they start).
		{Name: "github-users", Hosts: api, Paths: []string{"/user", "/users/*"}, Methods: []string{"GET", "HEAD"}, Action: "allow"},
		// GraphQL: the github-graphql guard reads each request and allows
		// queries, and mutations only from GraphQLWriteMutations with
		// github-write.
		{Name: "github-graphql", Hosts: api, Paths: []string{"/graphql"}, Methods: []string{"POST"}, Action: "allow"},
		{Name: "git-fetch", Hosts: gh, Action: "allow", Methods: []string{"GET", "POST"}, Paths: []string{
			"/" + repo + ".git/info/refs", "/" + repo + "/info/refs",
			"/" + repo + ".git/git-upload-pack", "/" + repo + "/git-upload-pack",
		}},
	}
	if write {
		rules = append(rules,
			ruleFile{Name: "github-write", Hosts: api, Paths: []string{r + "/**"}, Methods: writes, Action: "allow"},
			ruleFile{Name: "git-push", Hosts: gh, Methods: []string{"POST"}, Action: "allow", Paths: []string{
				"/" + repo + ".git/git-receive-pack", "/" + repo + "/git-receive-pack",
			}},
		)
	}
	return rules
}

// ---- scrub-git ----

// cmdScrubGit removes the credentials actions/checkout stores for later
// git commands: http.<url>.extraheader entries, includeIf entries that
// point at a credentials file, and user:token@ in remote URLs. It works on
// the repository's config and on every submodule config under .git.
func cmdScrubGit(args []string) error {
	fl := flag.NewFlagSet("scrub-git", flag.ContinueOnError)
	ws := fl.String("workspace", ".", "repository to clean")
	tmp := fl.String("runner-temp", os.Getenv("RUNNER_TEMP"), "only credential files under this directory are deleted")
	if err := fl.Parse(args); err != nil {
		return err
	}
	gitDir := filepath.Join(*ws, ".git")
	st, err := os.Lstat(gitDir)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Println("kcci: no .git in the workspace; nothing to clean")
		return nil
	} else if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("%s is not a directory (worktree or gitfile); clean it by hand", gitDir)
	}
	var configs []string
	err = filepath.WalkDir(gitDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if !d.IsDir() && d.Name() == "config" && (p == filepath.Join(gitDir, "config") || strings.Contains(p, string(filepath.Separator)+"modules"+string(filepath.Separator))) {
			configs = append(configs, p)
		}
		return nil
	})
	if err != nil {
		return err
	}
	removed := 0
	for _, cf := range configs {
		n, err := scrubConfig(cf, *tmp)
		if err != nil {
			return fmt.Errorf("%s: %w", cf, err)
		}
		removed += n
	}
	fmt.Printf("kcci: removed %d stored git credential entr%s\n", removed, map[bool]string{true: "y", false: "ies"}[removed == 1])
	return nil
}

var userinfoRe = regexp.MustCompile(`^(https?://)[^/@]+@`)

func scrubConfig(cf, runnerTemp string) (int, error) {
	out, err := exec.CommandContext(context.Background(), "git", "config", "--file", cf, "--null", "--list").Output() //nolint:gosec // cf is a config file found under .git
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && len(ee.Stderr) == 0 {
			return 0, nil // empty config
		}
		return 0, err
	}
	n := 0
	for _, kv := range strings.Split(string(out), "\x00") {
		k, v, ok := strings.Cut(kv, "\n")
		if !ok {
			continue
		}
		lk := strings.ToLower(k)
		switch {
		case strings.HasPrefix(lk, "http.") && strings.HasSuffix(lk, ".extraheader"):
			if err := unsetAll(cf, k); err != nil {
				return n, err
			}
			n++
		case strings.HasPrefix(lk, "includeif.") && strings.HasSuffix(lk, ".path"):
			if !credentialInclude(v) {
				continue
			}
			if err := unsetAll(cf, k); err != nil {
				return n, err
			}
			if runnerTemp != "" && isUnder(v, runnerTemp) {
				_ = os.Remove(v)
			}
			n++
		case strings.HasPrefix(lk, "remote.") && strings.HasSuffix(lk, ".url") && userinfoRe.MatchString(v):
			clean := userinfoRe.ReplaceAllString(v, "$1")
			if err := exec.CommandContext(context.Background(), "git", "config", "--file", cf, "--replace-all", k, clean).Run(); err != nil { //nolint:gosec // arguments, not a shell
				return n, err
			}
			n++
		}
	}
	return n, nil
}

// credentialInclude reports whether an included config file holds an
// extraheader (actions/checkout v5 and later keep the token there).
func credentialInclude(path string) bool {
	b, err := os.ReadFile(path)
	if err != nil {
		return strings.Contains(strings.ToLower(filepath.Base(path)), "credential")
	}
	return bytes.Contains(bytes.ToLower(b), []byte("extraheader"))
}

func unsetAll(cf, key string) error {
	return exec.CommandContext(context.Background(), "git", "config", "--file", cf, "--unset-all", key).Run() //nolint:gosec // arguments, not a shell
}

func isUnder(p, dir string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// ---- scan ----

// Needles returns every form of every secret the scan looks for: the forms
// the gateway scrubs from responses, plus git's Basic auth header value.
func Needles(names, values []string) []secrets.Pair {
	var pairs []secrets.Pair
	for i, v := range values {
		if i >= len(names) || len(v) < 8 {
			continue
		}
		name := names[i]
		forms := secrets.Variants([]byte(v))
		for _, user := range []string{"x-access-token:", "git:", "token:"} {
			forms = append(forms, []byte(base64.StdEncoding.EncodeToString([]byte(user+v))))
		}
		for _, f := range forms {
			pairs = append(pairs, secrets.Pair{Name: name, From: f, To: nil})
		}
	}
	return pairs
}

// cmdScan reads NAME=VALUE lines from stdin (the real secrets) and looks
// for any form of them in files under the given roots and, with -proc, in
// the environment and command line of every process this user can read.
// It prints where it found something, never what.
func cmdScan(args []string, stdin io.Reader, w io.Writer) (bool, error) {
	fl := flag.NewFlagSet("scan", flag.ContinueOnError)
	proc := fl.Bool("proc", false, "also scan /proc/*/environ and /proc/*/cmdline")
	budget := fl.Duration("timeout", 3*time.Minute, "stop after this long (reported as incomplete)")
	maxSize := fl.Int64("max-file-mb", 256, "skip larger files")
	since := fl.Int64("since", 0, "read only files changed at or after this Unix time (files from before the job cannot hold its secrets)")
	var skip multi
	fl.Var(&skip, "skip", "directory to skip; repeatable")
	if err := fl.Parse(args); err != nil {
		return false, err
	}
	var names, values []string
	sc := bufio.NewScanner(stdin)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		n, v, ok := strings.Cut(sc.Text(), "=")
		if ok && v != "" {
			names, values = append(names, n), append(values, v)
		}
	}
	if err := sc.Err(); err != nil {
		return false, err
	}
	if len(values) == 0 {
		return false, errors.New("no secrets on stdin")
	}
	rep := secrets.NewReplacer(Needles(names, values))
	maxNeedle := 0
	for _, p := range rep.Pairs() {
		if len(p.From) > maxNeedle {
			maxNeedle = len(p.From)
		}
	}
	deadline := time.Now().Add(*budget)
	skipSet := map[string]bool{"/proc": true, "/sys": true, "/dev": true}
	for _, s := range skip {
		skipSet[filepath.Clean(s)] = true
	}
	found := false
	var files, denied, older, large int
	report := func(where string, hits []string) {
		found = true
		sort.Strings(hits)
		fmt.Fprintf(w, "FOUND %s (%s)\n", where, strings.Join(uniq(hits), ", "))
	}
	buf := make([]byte, 1<<20)
	scanReader := func(where string, r io.Reader) {
		var carry []byte
		var hits []string
		for {
			n, err := r.Read(buf)
			if n > 0 {
				chunk := make([]byte, 0, len(carry)+n)
				chunk = append(append(chunk, carry...), buf[:n]...)
				hits = append(hits, rep.Contains(chunk)...)
				keep := maxNeedle - 1
				if keep > len(chunk) {
					keep = len(chunk)
				}
				carry = append([]byte(nil), chunk[len(chunk)-keep:]...)
			}
			if err != nil {
				break
			}
		}
		if len(hits) > 0 {
			report(where, hits)
		}
	}
	incomplete := false
	for _, root := range fl.Args() {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if time.Now().After(deadline) {
				incomplete = true
				return filepath.SkipAll
			}
			if err != nil {
				denied++
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if skipSet[filepath.Clean(p)] {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			if *since > 0 && info.ModTime().Unix() < *since {
				older++
				return nil
			}
			if info.Size() > *maxSize<<20 {
				large++
				return nil
			}
			f, err := os.Open(p) //nolint:gosec // reading every file is the point
			if err != nil {
				denied++
				return nil
			}
			files++
			scanReader(p, f)
			_ = f.Close()
			return nil
		})
	}
	procs := 0
	if *proc {
		ents, _ := os.ReadDir("/proc")
		for _, e := range ents {
			if _, err := strconv.Atoi(e.Name()); err != nil {
				continue
			}
			for _, part := range []string{"environ", "cmdline"} {
				b, err := os.ReadFile("/proc/" + e.Name() + "/" + part)
				if err != nil {
					continue
				}
				procs++
				if hits := rep.Contains(b); len(hits) > 0 {
					report("/proc/"+e.Name()+"/"+part, hits)
				}
			}
		}
	}
	state := "complete"
	if incomplete {
		state = "INCOMPLETE (time budget)"
	}
	fmt.Fprintf(w, "scan %s: %d files read, %d older than the job, %d not readable, %d over %d MB not read, %d process files read, secrets found: %v\n", state, files, older, denied, large, *maxSize, procs, found)
	return found, nil
}

func uniq(s []string) []string {
	var out []string
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}
