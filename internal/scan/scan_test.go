// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Every fixture under testdata and exactly the findings it must give, as
// "rule severity". Safe fixtures must give nothing at low or above.
var fixtures = map[string][]string{
	"bad-agentic":         {"agentic-workflow-open-roles medium", "outsider-starts-agent critical"},
	"bad-anchors-matrix":  {"outsider-starts-agent high"},
	"bad-claude-comment":  {"agent-reads-outsider-text medium"},
	"bad-claude-open":     {"outsider-starts-agent high"},
	"bad-cli-yolo":        {"outsider-starts-agent critical", "event-text-in-prompt high"},
	"bad-codex-multipass": {"agent-reads-outsider-text medium", "agent-shared-workspace medium", "agent-reads-outsider-text medium"},
	"bad-composite":       {"outsider-starts-agent critical", "event-text-in-prompt high"},
	"bad-cred-files":      {"agent-verbose-log high", "credentials-before-agent high", "outsider-starts-agent high"},
	"bad-dependabot":      {"agent-verbose-log high", "outsider-starts-agent high", "agent-long-lived-token medium"},
	"bad-gemini-issue":    {"outsider-starts-agent critical", "event-text-in-prompt high"},
	"bad-or-gate":         {"outsider-starts-agent high"},
	"bad-output-eval":     {"agent-output-in-shell high"},
	"bad-permission-step": {"agent-reads-outsider-text medium"},
	"bad-pr-target-gated": {"agent-runs-pr-code medium"},
	"bad-pr-target-head":  {"agent-runs-pr-code high", "outsider-starts-agent high"},
	"bad-reusable":        {"outsider-starts-agent high"},
	// codex-action keeps its key in a proxy the agent can't read, so only
	// the pasted prompt is left.
	"bad-reusable-inputs": {"event-text-in-prompt medium"},
	"bad-self-hosted":     {"agent-self-hosted-fork-pr medium"},
	"bad-settings":        {"agent-config-unrestricted low", "agent-unrestricted info"},
	// A check in a needed job carries over: no "anyone can start" finding,
	// but the agent still reads outsiders' text while holding a key.
	"gated-needs":            {"agent-reads-outsider-text medium"},
	"gated-dispatch-pattern": {"agent-reads-outsider-text medium", "agent-reads-outsider-text medium"},
	"bad-needs-always":       {"outsider-starts-agent high"},
	// New issues reach the dispatch job for anyone; the agent jobs run on
	// its output, which the scan cannot evaluate, so unclear, not high.
	"dispatch-open-issues": {"outsider-starts-agent medium unclear", "outsider-starts-agent medium unclear", "agent-reads-outsider-text medium"},
	// gh-aw: a compiled lock with no .md source is read like any
	// workflow; its pre_activation role check carries through
	// activation to the agent, and to detection, which runs only when
	// the agent did. Comments from trusted users still carry thread text.
	"gated-ghaw-lock": {"agent-reads-outsider-text high", "agent-reads-outsider-text medium"},
	// roles: all under on: opens it, so the lock beside it is read too.
	"bad-ghaw-roles-under-on": {"agentic-workflow-open-roles medium", "outsider-starts-agent high"},
	// A follow-up of a fork pull_request run has secrets.
	"bad-workflow-run-fork": {"outsider-starts-agent high"},
	// codex-action keeps the key in its proxy: anyone can start it, but
	// it can't read the key.
	"bad-codex-proxied": {"outsider-starts-agent low"},
	// env -i alone keeps nothing out; running as another user might, but
	// the files can't show it, so it's unclear rather than lowered.
	"unclear-other-user": {"outsider-starts-agent high unclear"},
	// A permission lookup in the script a gate job runs.
	"gated-script-gate": {"agent-reads-outsider-text high"},
	// The same gate when the script isn't there to read.
	"unclear-script-gate": {"outsider-starts-agent medium unclear"},
	// Settings the files don't show.
	"unclear-environment-vars":      {"outsider-starts-agent high unclear"},
	"unclear-repo-guard":            {"outsider-starts-agent high unclear"},
	"safe-shell-text":               nil,
	"safe-workflow-run-push":        nil,
	"safe-workflow-run-event-check": {"agent-unrestricted info"},
	"safe-author-ids":               {"agent-unrestricted info"},
	// Review findings F-50 to F-58: each gave less on the first version
	// of these rules.
	"bad-inference-mcp":          {"event-text-in-prompt high", "outsider-starts-agent critical"},
	"bad-env-i-same-user":        {"outsider-starts-agent critical"},
	"bad-user-fields-compared":   {"outsider-starts-agent critical"},
	"bad-always-not-skipped":     {"outsider-starts-agent critical"},
	"unclear-script-mentions":    {"outsider-starts-agent medium unclear"},
	"bad-workflow-run-same-name": {"outsider-starts-agent critical"},
	"bad-timeout-bash":           {"outsider-starts-agent critical"},
	"gated-actor-permission":     {"agent-reads-outsider-text high"},
	"unclear-dispatch-chain":     {"agent-unrestricted info", "outsider-starts-agent critical unclear"},
	"safe-ghaw-lock-with-source": nil,
	"bad-dollar-local":           {"outsider-starts-agent critical"}, // "$/" is this repository, like "./"
	// F-63: every dispatch form outsiders can send leads to the workflow it
	// starts, as unclear. A repository_dispatch of another type starts nothing.
	"unclear-dispatch-gh-api":       {"outsider-starts-agent high unclear"},
	"unclear-dispatch-curl":         {"outsider-starts-agent high unclear"},
	"unclear-dispatch-script":       {"outsider-starts-agent high unclear"},
	"unclear-repo-dispatch-script":  {"outsider-starts-agent high unclear"},
	"unclear-repo-dispatch-action":  {"outsider-starts-agent high unclear"},
	"unclear-repo-dispatch-gh-api":  {"outsider-starts-agent high unclear"},
	"unclear-repo-dispatch-curl":    {"outsider-starts-agent high unclear"},
	"unclear-dispatch-named-repo":   {"outsider-starts-agent high unclear"}, // this repository's name unknown
	"safe-repo-dispatch-other-type": nil,
	"bad-sudo-keep-env":             {"outsider-starts-agent critical"}, // F-64: sudo -E keeps the secrets
	"gated-owner-only":              {"agent-reads-outsider-text high"}, // F-67: only the owner
	// F-63: more ways to send a dispatch.
	"unclear-dispatch-script-oneline":  {"outsider-starts-agent high unclear"},
	"unclear-dispatch-spread-repo":     {"outsider-starts-agent high unclear"},
	"unclear-dispatch-octokit-request": {"outsider-starts-agent high unclear"},
	"unclear-dispatch-curl-expr":       {"outsider-starts-agent high unclear"},
	"unclear-dispatch-numeric-id":      {"outsider-starts-agent high unclear"}, // any listener
	"unclear-dispatch-script-file":     {"outsider-starts-agent high unclear"}, // type set at run time
	"unclear-repo-dispatch-oneline":    {"outsider-starts-agent high unclear"},
	"unclear-slash-command-anyone":     {"outsider-starts-agent high unclear"},
	"gated-slash-command-writers":      nil, // dispatches for writers only
	"gated-event-name-check":           nil, // names the event, sends nothing
	"safe-dispatch-named-with-inputs":  nil, // starts build.yml only
	// F-65: !failure() follows a check that fails its job, not a skip.
	"gated-not-failure-check-step": {"agent-reads-outsider-text high"},
	"bad-not-failure-skip-gate":    {"outsider-starts-agent critical"},
	// F-70, F-71
	"unclear-dispatch-gh-global-flags":      {"outsider-starts-agent high unclear"},
	"unclear-slash-command-permission-expr": {"outsider-starts-agent high unclear"},
	// F-74: a check that doesn't stop its job when it fails is no gate.
	"bad-check-continue-on-error":          {"event-text-in-prompt high", "outsider-starts-agent critical"},
	"unclear-check-continue-on-error-expr": {"event-text-in-prompt high", "outsider-starts-agent critical unclear"},
	"unclear-gate-job-continue-on-error":   {"event-text-in-prompt high", "outsider-starts-agent critical unclear"},
	"bad-check-or-true":                    {"event-text-in-prompt high", "outsider-starts-agent critical"},
	"bad-check-set-plus-e":                 {"event-text-in-prompt high", "outsider-starts-agent critical"},
	"gated-check-set-plus-e-exit":          {"agent-reads-outsider-text high", "event-text-in-prompt medium"},
	"bad-check-exit-zero":                  {"event-text-in-prompt high", "outsider-starts-agent critical"},
	"bad-same-job-always":                  {"event-text-in-prompt high", "outsider-starts-agent critical"},
	"unclear-gate-script-catches":          {"event-text-in-prompt high", "outsider-starts-agent medium unclear"},
	"unclear-gate-script-default-true":     {"event-text-in-prompt high", "outsider-starts-agent medium unclear"},
	"gated-gate-case-exit":                 {"agent-reads-outsider-text high", "event-text-in-prompt medium"},
	"gated-gate-deny-and-exit":             {"agent-reads-outsider-text high", "event-text-in-prompt medium"},
	"gated-gate-shell-output":              {"agent-reads-outsider-text high", "event-text-in-prompt medium"},
	"unclear-gate-exit-on-lookup-error":    {"event-text-in-prompt high", "outsider-starts-agent critical unclear"},
	"unclear-gate-exit-wrong-branch":       {"event-text-in-prompt high", "outsider-starts-agent critical unclear"},
	"unclear-gate-output-not-false":        {"event-text-in-prompt high", "outsider-starts-agent medium unclear"},
	"unclear-gate-output-default-true":     {"event-text-in-prompt high", "outsider-starts-agent medium unclear"},
	"gated-gate-script-output":             {"agent-reads-outsider-text high", "event-text-in-prompt medium"},
	// F-76: only forms known to stop count; other lookups are unclear.
	"unclear-check-grepq-in-if":       {"event-text-in-prompt high", "outsider-starts-agent critical unclear"},
	"unclear-check-exit-in-string":    {"event-text-in-prompt high", "outsider-starts-agent critical unclear"},
	"unclear-check-uncalled-function": {"event-text-in-prompt high", "outsider-starts-agent critical unclear"},
	"gated-check-called-function":     {"agent-reads-outsider-text high", "event-text-in-prompt medium"},
	"gated-check-grepq-last":          {"agent-reads-outsider-text high", "event-text-in-prompt medium"},
	// F-77: an output gate counts when the condition reads the lookup's output.
	"gated-output-same-job":         {"agent-reads-outsider-text high", "event-text-in-prompt medium"},
	"gated-output-needs":            {"agent-reads-outsider-text high", "event-text-in-prompt medium"},
	"unclear-output-not-from-check": {"event-text-in-prompt high", "outsider-starts-agent medium unclear"},
	"gated-dispatch-maintainer":     nil, // only writers start the dispatch
	// F-69: the issue or PR author gates only events where they act.
	"bad-issue-author-on-comment":     {"outsider-starts-agent critical"},
	"bad-pr-author-on-review-comment": {"outsider-starts-agent critical"},
	"bad-issue-assoc-on-comment":      {"outsider-starts-agent critical"},
	"gated-issue-author-on-issues":    {"agent-unrestricted info"},
	// A model call with no tools: anyone can start it or write its prompt,
	// but there is nothing it could take, so low.
	"open-inference":        {"event-text-in-prompt low", "outsider-starts-agent low"},
	"open-inference-output": {"outsider-starts-agent low unclear"},
	"open-pr-agent":         {"outsider-starts-agent low"},
	"gated-inference":       nil,
	// allow-bots opens every event, not only pull requests and comments.
	"bad-codex-allow-bots":    {"outsider-starts-agent low"},
	"bad-aider-yes":           {"outsider-starts-agent critical"},
	"bad-settings-gemini":     {"agent-config-unrestricted low"},
	"safe-settings-gemini":    nil,
	"safe-agentic":            nil,
	"safe-fork-pr":            nil,
	"safe-gated-author":       nil,
	"safe-ignored":            nil,
	"safe-kryptcode":          nil,
	"safe-not-agents":         nil,
	"safe-reusable-no-caller": nil,
	"safe-trusted-triggers":   {"agent-unrestricted info"},
}

func TestFixtures(t *testing.T) {
	dirs, err := os.ReadDir("testdata")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		if _, ok := fixtures[d.Name()]; !ok {
			t.Errorf("testdata/%s has no expected findings in the fixtures table", d.Name())
		}
	}
	for name, want := range fixtures {
		t.Run(name, func(t *testing.T) {
			res, err := Repo(filepath.Join("testdata", name))
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Errors) > 0 {
				t.Fatalf("errors: %v", res.Errors)
			}
			var got []string
			for _, f := range res.Findings {
				g := f.Rule + " " + f.Severity.String()
				if f.Unclear() {
					g += " unclear"
				}
				got = append(got, g)
				if f.Path == "" || f.Line < 1 || f.Title == "" || f.Fix == "" {
					t.Errorf("incomplete finding: %+v", f)
				}
			}
			a, b := append([]string(nil), got...), append([]string(nil), want...)
			sort.Strings(a)
			sort.Strings(b)
			if strings.Join(a, "\n") != strings.Join(b, "\n") {
				var buf bytes.Buffer
				_ = WriteText(&buf, res, res.Findings)
				t.Fatalf("findings differ\n got: %q\nwant: %q\n%s", a, b, buf.String())
			}
		})
	}
}

func TestFindingDetails(t *testing.T) {
	res, err := Repo("testdata/bad-claude-open")
	if err != nil {
		t.Fatal(err)
	}
	f := res.Findings[0]
	if f.Line != 13 || f.Job != "claude" || !strings.Contains(strings.Join(f.Why, " "), `allowed_non_write_users: "*"`) {
		t.Fatalf("%+v", f)
	}
	if !strings.Contains(strings.Join(f.Reaches, " "), "ANTHROPIC_API_KEY") || !strings.Contains(strings.Join(f.Reaches, " "), "contents: write") {
		t.Fatalf("reaches: %v", f.Reaches)
	}
	if (actionAdvice != "" && !strings.Contains(f.Fix, ActionRef)) || !strings.Contains(f.Fix, "Agentic Workflows") {
		t.Fatalf("fix should name both ways to keep keys from the agent: %s", f.Fix)
	}

	res, _ = Repo("testdata/bad-composite")
	for _, f := range res.Findings {
		if !strings.Contains(f.Via, ".github/actions/ai/action.yml") || f.Line != 8 {
			t.Fatalf("composite finding should point at the calling step and name the action: %+v", f)
		}
	}
	// Only new issues are open to anyone in the dispatch layout; comment
	// and review events pass an author check written with ||.
	res, _ = Repo("testdata/dispatch-open-issues")
	for _, f := range res.Findings {
		if f.Rule == RuleOutsiderStart && (len(f.Why) == 0 || !strings.HasPrefix(f.Why[0], "started by issues (opened, reopened), which")) {
			t.Fatalf("event list too wide: %q", f.Why)
		}
	}
	// With roles: all the compiled lock is read too, since what the agent
	// reaches depends on it; with gh-aw's role check, the .md is enough.
	res, _ = Repo("testdata/bad-agentic")
	if len(res.Generated) != 0 {
		t.Fatalf("lock of an open workflow skipped: %v", res.Generated)
	}
	res, _ = Repo("testdata/bad-ghaw-roles-under-on")
	if len(res.Generated) != 0 {
		t.Fatalf("lock of an open workflow skipped: %v", res.Generated)
	}
	res, _ = Repo("testdata/safe-ghaw-lock-with-source")
	if len(res.Generated) != 1 {
		t.Fatalf("lock beside a gated .md, with a long first line, not skipped: %v", res.Generated)
	}
}

func TestCLICalls(t *testing.T) {
	cases := map[string]string{
		`claude -p "hi"`: "Claude Code",
		`npx -y @anthropic-ai/claude-code@2.1.0 -p x`: "Claude Code",
		`timeout 600 claude --print x`:                "Claude Code",
		`FOO=1 codex exec "x"`:                        "Codex",
		`npx @google/gemini-cli -p "x"`:               "Gemini CLI",
		`out=$(gemini -p "x")`:                        "Gemini CLI",
		`cd src && opencode run "x"`:                  "OpenCode",
		`sudo -E env A=b claude -p x`:                 "Claude Code",
		`pnpm dlx @openai/codex exec x`:               "Codex",
		`/usr/local/bin/claude -p x`:                  "Claude Code",
		`claude --version`:                            "",
		`codex login --api-key x`:                     "",
		`npm install -g @anthropic-ai/claude-code`:    "",
		`echo "claude -p x"`:                          "",
		`# claude -p x`:                               "",
		`opencode serve`:                              "",
		`ls claude/`:                                  "",
		`./claude.sh`:                                 "",
		`goose session`:                               "",
	}
	for in, want := range cases {
		calls := findCLICalls(in)
		got := ""
		if len(calls) > 0 {
			got = calls[0].CLI.Name
		}
		if got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
	// Here-documents and line continuations.
	script := "cat <<EOF\nclaude -p inside\nEOF\ncodex exec \\\n  --yolo \"x\"\n"
	calls := findCLICalls(script)
	if len(calls) != 1 || calls[0].CLI.Name != "Codex" || calls[0].Line != 3 || !strings.Contains(calls[0].Args, "--yolo") {
		t.Fatalf("%+v", calls)
	}
}

func TestUnrestrictedTools(t *testing.T) {
	cases := []struct {
		in   map[string]value
		args string
		want string
	}{
		{map[string]value{"claude_args": {Text: `--allowedTools "Bash(*)" Read --model x`}}, "", "Bash(*)"},
		{map[string]value{"claude_args": {Text: `--allowedTools Bash,Read`}}, "", "Bash"},
		{map[string]value{"allowed_tools": {Text: "Read,WebFetch"}}, "", "WebFetch"},
		{map[string]value{"claude_args": {Text: `--allowedTools "Bash(git diff:*)" Read`}, "prompt": {Text: "Use Bash and WebFetch freely"}}, "", ""},
		{map[string]value{"settings": {Text: `{"permissions": {"allow": ["Bash(npm test)", "Read"]}}`}}, "", ""},
		{nil, `-p x --allowed-tools "Bash"`, "Bash"},
	}
	for _, c := range cases {
		if got := strings.Join(unrestrictedTools(c.in, c.args), ","); got != c.want {
			t.Errorf("%v %q: got %q, want %q", c.in, c.args, got, c.want)
		}
	}
}

func TestGate(t *testing.T) {
	cases := map[string]bool{
		"github.event.comment.author_association == 'OWNER'":                                                                                                            true,
		"${{ github.event.comment.author_association == 'MEMBER' }}":                                                                                                    true,
		`contains(fromJSON('["OWNER","MEMBER","COLLABORATOR"]'), github.event.comment.author_association)`:                                                              true,
		`contains(fromJSON('["OWNER","CONTRIBUTOR"]'), github.event.comment.author_association)`:                                                                        false,
		"github.event.comment.author_association != 'NONE'":                                                                                                             false,
		"contains(github.event.comment.body, '@claude')":                                                                                                                false,
		"github.event.comment.author_association == 'OWNER' || contains(github.event.comment.body, 'x')":                                                                false,
		"contains(github.event.comment.body, '@claude') && (github.event.comment.author_association == 'OWNER' || github.event.comment.author_association == 'MEMBER')": true,
		"github.actor == 'octocat'":                                          true,
		"github.actor == 'dependabot[bot]'":                                  false,
		"github.event.pull_request.head.repo.full_name == github.repository": true,
		"github.event.label.name == 'ai'":                                    true,
		"contains(github.event.issue.labels.*.name, 'ai')":                   false,
		"github.actor == github.repository_owner":                            true,
		"":                                 false,
		"always()":                         false,
		"steps.perm.outputs.ok == 'true'":  true,
		"steps.other.outputs.ok == 'true'": false,
		"steps.perm.outputs.ok != 'false'": false,
		"steps.perm.outputs.ok == 'yes'":   false,
		"github.event_name == 'workflow_dispatch' || github.event.comment.author_association == 'OWNER'": true,
		"github.event_name == 'issue_comment' || github.event.comment.author_association == 'OWNER'":     false,
	}
	for c, want := range cases {
		if got, _ := gateIn(c, map[string]bool{"perm.ok=true": true}); got != want {
			t.Errorf("%q: got %v, want %v", c, got, want)
		}
	}
}

func TestGatePerEvent(t *testing.T) {
	cond := "(github.event_name == 'issues') || contains(fromJSON('[\"OWNER\",\"MEMBER\"]'), github.event.comment.author_association)"
	cases := []struct {
		cond, event string
		want        bool
	}{
		{cond, "issue_comment", true},
		{"contains(fromJSON('[\"OWNER\", \"MEMBER\", \"COLLABORATOR\"]'), github.event.comment.author_association || github.event.review.author_association || github.event.issue.author_association)", "pull_request_review", true},
		{"contains(fromJSON('[\"OWNER\"]'), github.event.comment.author_association || github.event.comment.body)", "issue_comment", false},
		{cond, "issues", false},
		{"github.event_name == 'issue_comment' && github.event.comment.author_association == 'OWNER'", "issues", true}, // never runs on issues
		{"github.event_name != 'issues'", "issues", true},
		{"github.event_name != 'issues'", "issue_comment", false},
		{"(contains(github.event.comment.body, '@x') || github.event.comment.author_association == 'OWNER')", "issue_comment", false},
		{"!(github.event.comment.author_association == 'OWNER')", "issue_comment", false},
		{"!github.event.pull_request.head.repo.fork", "pull_request_target", true},
		{"((github.event_name == 'issues' && github.event.issue.author_association == 'OWNER')) || (github.event_name == 'issue_comment' && github.event.comment.author_association == 'MEMBER')", "issues", true},
	}
	for _, c := range cases {
		if got, _ := gateFor(c.cond, nil, c.event); got != c.want {
			t.Errorf("%q on %s: got %v, want %v", c.cond, c.event, got, c.want)
		}
	}
}

func TestExpressions(t *testing.T) {
	names, all := secretNames("${{ secrets.A }} ${{ secrets['B-C'] }} ${{ secrets.GITHUB_TOKEN }} secrets.NOT_IN_EXPR")
	if strings.Join(names, ",") != "A,B-C" || all {
		t.Fatalf("%v %v", names, all)
	}
	if _, all := secretNames("${{ toJSON(secrets) }}"); !all {
		t.Fatal("toJSON(secrets) is every secret")
	}
	if _, all := secretNames("${{ secrets[matrix.k] }}"); !all {
		t.Fatal("computed secret name counts as every secret")
	}
	for _, s := range []string{"${{ github.event.issue.body }}", "${{ github.event.pull_request.title }}", "${{ github.head_ref }}", "${{ github.event.comment.body }}", "${{ toJSON(github.event) }}", "${{ github.event.workflow_run.head_branch }}"} {
		if len(tainted(s)) == 0 {
			t.Errorf("%s should be outsider text", s)
		}
	}
	for _, s := range []string{"${{ github.event.issue.number }}", "${{ github.event.pull_request.head.sha }}", "${{ github.repository }}", "github.event.issue.body"} {
		if len(tainted(s)) != 0 {
			t.Errorf("%s should not be outsider text", s)
		}
	}
}

func TestIgnoreComments(t *testing.T) {
	if !ignoreMatches("  # kryptcode: ignore", "x") || !ignoreMatches("- uses: a # kryptcode: ignore[a, b]", "b") {
		t.Fatal("ignore not matched")
	}
	if ignoreMatches("# kryptcode: ignore[a]", "b") || ignoreMatches("# kryptcode: ignore[a]", "") {
		t.Fatal("a rule list must only hide those rules")
	}
}

func TestLocalPathStaysInRepo(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "action.yml"), []byte("runs:\n  using: composite\n  steps: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Skip("symlinks not available:", err)
	}
	a := &analyzer{root: root}
	for _, ref := range []string{"./../x", "./a/../../x", "./link"} {
		if _, ok := a.localPath(ref); ok {
			t.Errorf("%s should be refused", ref)
		}
	}
	if p, ok := a.localPath("./.github/actions/x@main"); !ok || p != ".github/actions/x" {
		t.Errorf("got %q %v", p, ok)
	}
}

func TestBrokenInput(t *testing.T) {
	dir := t.TempDir()
	wf := filepath.Join(dir, ".github", "workflows")
	if err := os.MkdirAll(wf, 0o700); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"bad.yml":   "on: [push\njobs: {",
		"list.yml":  "- a\n- b\n",
		"empty.yml": "",
		"odd.yml":   "on: issues\njobs:\n  a: 3\n  b:\n    steps: oops\n  c:\n    steps:\n      - 7\n      - uses: anthropics/claude-code-action\n",
		"loop.yml":  "on: issues\njobs:\n  a:\n    steps:\n      - uses: ./.github/actions/self\n",
	}
	for n, s := range files {
		if err := os.WriteFile(filepath.Join(wf, n), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	self := filepath.Join(dir, ".github", "actions", "self")
	_ = os.MkdirAll(self, 0o700)
	_ = os.WriteFile(filepath.Join(self, "action.yml"), []byte("runs:\n  using: composite\n  steps:\n    - uses: ./.github/actions/self\n    - run: claude -p x\n"), 0o600)
	res, err := Repo(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Errors) < 2 {
		t.Fatalf("want errors for broken files, got %v", res.Errors)
	}
	if res.Agents < 2 {
		t.Fatalf("want the agents in odd.yml and the self-referencing action found, got %d", res.Agents)
	}
}

func TestTextOutputCannotStartLogCommands(t *testing.T) {
	dir := t.TempDir()
	wf := filepath.Join(dir, ".github", "workflows")
	if err := os.MkdirAll(wf, 0o700); err != nil {
		t.Fatal(err)
	}
	src := "on: issue_comment\njobs:\n  call:\n    uses: \"evil/x/.github/workflows/a.yml@v1\\n::error::fake\\r::add-mask::x\"\n" +
		"  \"j\\n::warning::name\":\n    runs-on: ubuntu-latest\n    steps:\n      - name: \"s\\n::stop-commands::t\"\n        run: claude -p x\n        env:\n          K: ${{ secrets.K }}\n"
	if err := os.WriteFile(filepath.Join(wf, "a.yml"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Repo(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) == 0 || len(res.Notes) == 0 {
		t.Fatalf("probe should give a finding and a note: %+v", res)
	}
	var buf bytes.Buffer
	if err := WriteText(&buf, res, res.Findings); err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(buf.String(), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "::") {
			t.Fatalf("output line starts a log command: %q\n%s", line, buf.String())
		}
	}
	if Clean("a\nb\x1b[31m\u2028c") != `a\nb\u001b[31m\u2028c` {
		t.Fatalf("got %q", Clean("a\nb\x1b[31m\u2028c"))
	}
}

func TestSettingsSymlinkOutsideRepoIgnored(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.json")
	if err := os.WriteFile(outside, []byte(`{"permissions":{"defaultMode":"bypassPermissions"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	wf := filepath.Join(dir, ".github", "workflows")
	_ = os.MkdirAll(wf, 0o700)
	_ = os.MkdirAll(filepath.Join(dir, ".claude"), 0o700)
	_ = os.WriteFile(filepath.Join(wf, "a.yml"), []byte("on: push\njobs:\n  a:\n    steps:\n      - run: claude -p x\n"), 0o600)
	if err := os.Symlink(outside, filepath.Join(dir, ".claude", "settings.json")); err != nil {
		t.Skip("symlinks not available:", err)
	}
	res, err := Repo(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Rule == RuleAgentConfig {
			t.Fatalf("read a settings file outside the repository: %+v", f)
		}
	}
	// The same file inside the repository is read.
	_ = os.Remove(filepath.Join(dir, ".claude", "settings.json"))
	b, _ := os.ReadFile(outside)
	_ = os.WriteFile(filepath.Join(dir, ".claude", "settings.json"), b, 0o600)
	res, _ = Repo(dir)
	if len(res.Findings) != 1 || res.Findings[0].Rule != RuleAgentConfig {
		t.Fatalf("%+v", res.Findings)
	}
}

func TestParseErrorIsNotACleanResult(t *testing.T) {
	dir := t.TempDir()
	wf := filepath.Join(dir, ".github", "workflows")
	_ = os.MkdirAll(wf, 0o700)
	_ = os.WriteFile(filepath.Join(wf, "a.yml"), []byte("on: [push\n"), 0o600)
	res, err := Repo(dir)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	_ = WriteText(&buf, res, nil)
	if strings.Contains(buf.String(), "No AI agents found") || !strings.Contains(buf.String(), "1 file could not be read") {
		t.Fatalf("%s", buf.String())
	}
}

func TestSARIF(t *testing.T) {
	res, err := Repo("testdata/bad-cli-yolo")
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := WriteSARIF(&buf, res, res.Findings, "test"); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct{ ID string } `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex int    `json:"ruleIndex"`
				Level     string `json:"level"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string }    `json:"artifactLocation"`
						Region           struct{ StartLine int } `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	r := doc.Runs[0]
	if doc.Version != "2.1.0" || len(r.Results) != 2 {
		t.Fatalf("%s", buf.String())
	}
	for _, res := range r.Results {
		if r.Tool.Driver.Rules[res.RuleIndex].ID != res.RuleID {
			t.Fatalf("ruleIndex %d does not point at %s", res.RuleIndex, res.RuleID)
		}
		loc := res.Locations[0].PhysicalLocation
		if loc.ArtifactLocation.URI != ".github/workflows/agent.yml" || loc.Region.StartLine != 17 {
			t.Fatalf("%+v", loc)
		}
	}
	if r.Results[0].Level != "error" {
		t.Fatalf("critical should be error, got %s", r.Results[0].Level)
	}
}

func TestEveryRuleDocumented(t *testing.T) {
	doc, err := os.ReadFile("../../docs/SCAN.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range Rules {
		if !strings.Contains(string(doc), "### "+r.ID) {
			t.Errorf("docs/SCAN.md has no section for %s", r.ID)
		}
	}
}

func FuzzScan(f *testing.F) {
	for _, d := range []string{"bad-cli-yolo", "bad-composite", "bad-anchors-matrix", "bad-dependabot", "bad-codex-multipass"} {
		ents, _ := os.ReadDir(filepath.Join("testdata", d, ".github", "workflows"))
		for _, e := range ents {
			b, _ := os.ReadFile(filepath.Join("testdata", d, ".github", "workflows", e.Name()))
			f.Add(b)
		}
	}
	f.Fuzz(func(t *testing.T, src []byte) {
		dir := t.TempDir()
		p := filepath.Join(dir, "w.yml")
		if err := os.WriteFile(p, src, 0o600); err != nil {
			t.Fatal(err)
		}
		res, err := Files(dir, []string{p})
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		_ = WriteText(&buf, res, res.Findings)
		_ = WriteSARIF(&buf, res, res.Findings, "x")
	})
}

func TestRepoNameDecidesGuard(t *testing.T) {
	dir := filepath.Join("testdata", "unclear-repo-guard")
	other, err := RepoWith(dir, Options{Repo: "someone/another-tool"})
	if err != nil {
		t.Fatal(err)
	}
	if len(other.Findings) != 0 {
		t.Fatalf("copied workflow guarded to another repository should not run: %+v", other.Findings)
	}
	same, err := RepoWith(dir, Options{Repo: "Example-Org/example-tool"})
	if err != nil {
		t.Fatal(err)
	}
	if len(same.Findings) != 1 || same.Findings[0].Unclear() || same.Findings[0].Severity != High {
		t.Fatalf("in its own repository it is a plain high finding: %+v", same.Findings)
	}
	mem, err := MemoryWith(map[string][]byte{".github/workflows/copied.yml": mustRead(t, filepath.Join(dir, ".github", "workflows", "copied.yml"))}, Options{Repo: "someone/another-tool"})
	if err != nil {
		t.Fatal(err)
	}
	if len(mem.Findings) != 0 {
		t.Fatalf("MemoryWith should use the name too: %+v", mem.Findings)
	}
}

func TestOriginRepo(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := "[core]\n\tbare = false\n[remote \"upstream\"]\n\turl = https://github.com/wrong/one.git\n[remote \"origin\"]\n\turl = git@github.com:example-org/example-tool.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
	if err := os.WriteFile(filepath.Join(dir, ".git", "config"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := originRepo(dir); got != "example-org/example-tool" {
		t.Fatalf("originRepo = %q", got)
	}
}

func TestShellTextIsNotAnAgent(t *testing.T) {
	res, err := Repo(filepath.Join("testdata", "safe-shell-text"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Agents != 0 {
		t.Fatalf("quoted text, assignments, lookups and case patterns are not agent runs: %d", res.Agents)
	}
	for _, c := range []struct {
		line string
		want int
	}{
		{`bash -c "claude -p hi"`, 1},
		{`sudo runuser -u agent -- env -i HOME=/h claude -p hi`, 1},
		{`x=$(gemini -p "say hi")`, 1},
		{`echo "run claude later"`, 0},
		{`sed 's/&amp;/\&/g' file`, 0},
	} {
		if got := len(callsInLine(c.line, 0)); got != c.want {
			t.Errorf("%s: %d calls, want %d", c.line, got, c.want)
		}
	}
}

func TestUnclearStaysApart(t *testing.T) {
	res, err := Repo(filepath.Join("testdata", "unclear-environment-vars"))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := WriteText(&buf, res, res.Findings); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"Needs a human check (1)", "UNCLEAR ", "Unclear: job \"triage\" uses environment \"triage\"", "Unclear: it runs only when repository variable TRIAGE_ON", "No confirmed problems. 1 needs a human check."} {
		if !strings.Contains(out, want) {
			t.Errorf("text output lacks %q:\n%s", want, out)
		}
	}
	buf.Reset()
	if err := WriteJSON(&buf, res, res.Findings); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"certainty": "unclear"`) {
		t.Errorf("JSON lacks certainty: %s", buf.String())
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDispatchToAnotherRepository(t *testing.T) {
	dir := filepath.Join("testdata", "unclear-dispatch-named-repo")
	res, err := RepoWith(dir, Options{Repo: "example-org/this-repo"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("a dispatch to another repository starts nothing here: %+v", res.Findings)
	}
	res, err = RepoWith(dir, Options{Repo: "example-org/other-repo"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || !res.Findings[0].Unclear() {
		t.Fatalf("a dispatch to this repository by name is followed: %+v", res.Findings)
	}
}

func TestShellView(t *testing.T) {
	for _, c := range []struct {
		run  string
		stop bool
	}{
		{"p=$(gh api repos/o/r/collaborators/u/permission)\n[ \"$p\" = admin ] || exit 1", true},
		{"p=$(gh api repos/o/r/collaborators/u/permission)\n[ \"$p\" = admin ] || exit \"$CODE\"", true},
		{"p=$(gh api repos/o/r/collaborators/u/permission)\n[ \"$p\" = admin ] && exit 1", false},
		{"p=$(gh api repos/o/r/collaborators/u/permission)\necho 'exit 1'", false},
		{"cat <<EOF\nexit 1\nEOF\ngh api repos/o/r/collaborators/u/permission | grep -q admin || echo no", false},
		{"gh api repos/o/r/collaborators/u/permission | grep -q admin; echo done", true},
		{"set -o errexit\ngh api repos/o/r/collaborators/u/permission | grep -q admin", true},
		{"set +o errexit\ngh api repos/o/r/collaborators/u/permission | grep -q admin", false},
		{"function deny {\n  exit 1\n}\ngh api repos/o/r/collaborators/u/permission | grep -q admin || deny", true},
		{"function deny {\n  exit 1\n}\ngh api repos/o/r/collaborators/u/permission | grep -q admin || echo no", false},
		{"p=$(gh api repos/o/r/collaborators/u/permission)\n[ \"$p\" != admin ] && exit 1", true},
		{"p=$(gh api repos/o/r/collaborators/u/permission)\n[ \"$p\" != admin ] || exit 1", false},
		{"case $(gh api repos/o/r/collaborators/u/permission) in admin|write) ;; *) exit 1;; esac", true},
		{"p=$(gh api repos/o/r/collaborators/u/permission)\ncase \"$p\" in\n  admin) echo ok\n  ;;\n  *) exit 1\n  ;;\nesac", true},
		{"p=$(gh api repos/o/r/collaborators/u/permission)\ncase \"$p\" in\n  admin) exit 1\n  ;;\n  *) echo no\n  ;;\nesac", false},
		{"p=$(gh api repos/o/r/collaborators/u/permission)\nif [ \"$p\" = admin ]; then echo ok; else exit 1; fi", true},
		{"p=$(gh api repos/o/r/collaborators/u/permission)\nif [ \"$p\" = admin ]; then exit 1; fi", false},
	} {
		if got := permStops(c.run); got != c.stop {
			t.Errorf("permStops(%q) = %v, want %v", c.run, got, c.stop)
		}
	}
}

// The same files give the same report, to the letter, however often they are
// scanned. In the first, many equal reasons compete for the one that a
// finding names.
func TestSameReportEveryTime(t *testing.T) {
	const ties = `name: ties
on: issue_comment
env: {GH_A: "${{ secrets.LONG }}", GH_B: "${{ secrets.LONG }}"}
jobs:
  one: {runs-on: ubuntu-latest, if: "github.event.comment.author_association == 'OWNER'", steps: [{run: "true"}]}
  two: {runs-on: ubuntu-latest, if: "contains(github.event.comment.body, '/go')", steps: [{run: "true"}]}
  agent:
    needs: [one, two]
    runs-on: ubuntu-latest
    steps:
      - uses: anthropics/claude-code-action@v1
        env:
          GH_TOKEN: ${{ secrets.LONG }}
          GITHUB_TOKEN: ${{ secrets.LONG }}
          OTHER_TOKEN: ${{ secrets.LONG }}
          THIRD_TOKEN: ${{ secrets.THIRD }}
          TITLE: ${{ github.event.issue.title }}
          BODY: ${{ github.event.comment.body }}
        with:
          prompt: "${{ env.TITLE }} ${{ env.BODY }} ${{ github.event.issue.body }}"
          system_prompt: "${{ github.event.comment.body }}"
          claude_args: "--allowedTools Bash,Write --dangerously-skip-permissions"
          allowed_tools: "Bash(*)"
          settings: '{"permissions": {"allow": ["Bash(gh:*)", "Edit"]}}'
`
	scan := func(f func() (*Result, error)) string {
		t.Helper()
		r, err := f()
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	same := func(name string, times int, f func() (*Result, error)) {
		t.Helper()
		first := scan(f)
		for range times {
			if again := scan(f); again != first {
				t.Fatalf("%s: two reports:\n%s\n%s", name, first, again)
			}
		}
		if name == "ties" && !strings.Contains(first, "GH_TOKEN: secret LONG") {
			t.Errorf("the example no longer has a tie in it:\n%s", first)
		}
	}
	same("ties", 500, func() (*Result, error) {
		return Memory(map[string][]byte{".github/workflows/ties.yml": []byte(ties)})
	})
	dirs, err := filepath.Glob("testdata/*")
	if err != nil || len(dirs) < 100 {
		t.Fatalf("%d fixtures, %v", len(dirs), err)
	}
	for _, d := range dirs {
		same(d, 10, func() (*Result, error) { return Repo(d) })
	}
}
