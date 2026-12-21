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
	"bad-agentic":         {"agentic-workflow-open-roles medium"},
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
	"bad-reusable-inputs": {"agent-reads-outsider-text medium", "event-text-in-prompt medium"},
	"bad-self-hosted":     {"agent-self-hosted-fork-pr medium"},
	"bad-settings":        {"agent-config-unrestricted low", "agent-unrestricted info"},
	// A check in a needed job carries over: no "anyone can start" finding,
	// but the agent still reads outsiders' text while holding a key.
	"gated-needs":            {"agent-reads-outsider-text medium"},
	"gated-dispatch-pattern": {"agent-reads-outsider-text medium", "agent-reads-outsider-text medium"},
	"bad-needs-always":       {"outsider-starts-agent high"},
	// New issues reach the dispatch job for anyone; the agent jobs run on
	// its output, which the scan cannot evaluate, so medium, not high.
	"dispatch-open-issues":    {"outsider-starts-agent medium", "outsider-starts-agent medium", "agent-reads-outsider-text medium"},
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
				got = append(got, f.Rule+" "+f.Severity.String())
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
	res, _ = Repo("testdata/bad-agentic")
	if len(res.Generated) != 1 || !strings.HasSuffix(res.Generated[0], "triage.lock.yml") {
		t.Fatalf("generated lock file not skipped: %v", res.Generated)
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
		"github.event_name == 'workflow_dispatch' || github.event.comment.author_association == 'OWNER'": true,
		"github.event_name == 'issue_comment' || github.event.comment.author_association == 'OWNER'":     false,
	}
	for c, want := range cases {
		if got, _ := gateIn(c, map[string]bool{"perm": true}); got != want {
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
	if err := WriteSARIF(&buf, res.Findings, "test"); err != nil {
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
		_ = WriteSARIF(&buf, res.Findings, "x")
	})
}
