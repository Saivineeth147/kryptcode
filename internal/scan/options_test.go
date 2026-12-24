// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"encoding/json"
	"strings"
	"testing"
)

// optionCase is one step of a workflow, and what the scan must say about
// the agent's options: a part of the reason, or "" for none.
type optionCase struct{ step, want string }

func quoted(s string) string { b, _ := json.Marshal(s); return string(b) }

func sh(script string) string { return "{run: " + quoted(script) + "}" }

func shEnv(script, env string) string {
	return "{run: " + quoted(script) + ", env: " + env + "}"
}

func checkOptions(t *testing.T, cases []optionCase) {
	t.Helper()
	for _, c := range cases {
		wf := "on: issues\nenv: {WF_ARGS: --yolo}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    env: {KEY: \"${{ secrets.KEY }}\"}\n    steps:\n      - " + c.step + "\n"
		res, err := Memory(map[string][]byte{".github/workflows/w.yml": []byte(wf)})
		if err != nil || len(res.Errors) > 0 {
			t.Fatalf("%s: %v %v", c.step, err, res.Errors)
		}
		got := ""
		for _, f := range res.Findings {
			if got == "" && f.Rule == RuleOutsiderStart { // the worst comes first
				got = f.Severity.String() + " " + strings.Join(f.Why, "; ")
			}
		}
		switch {
		case got == "":
			t.Errorf("%s: no agent found", c.step)
		case c.want == "" && !strings.HasPrefix(got, "high "):
			t.Errorf("%s: want no unsafe option, got %s", c.step, got)
		case c.want != "" && (!strings.HasPrefix(got, "critical ") || !strings.Contains(got, c.want)):
			t.Errorf("%s: want %q, got %s", c.step, c.want, got)
		}
	}
}

// F-110: an option counts however the workflow writes it.
func TestOptionForms(t *testing.T) {
	const claude = "uses: anthropics/claude-code-base-action@v1"
	checkOptions(t, []optionCase{
		// Aider.
		{sh(`aider --yes-always -m x`), "--yes-always"},
		{sh(`aider "--yes-always" -m x`), "--yes-always"},
		{sh(`aider '--yes' -m x`), "--yes-always"},
		{sh(`aider '-y' -m x`), "--yes-always"},
		{sh(`aider -y`), "--yes-always"},
		{sh(`aider --yes=true`), "--yes-always"},
		{sh("aider \\\n  \"--yes-always\" \\\n  -m x"), "--yes-always"},
		{sh("aider -m \"line one\nline two\" --yes-always"), "--yes-always"},
		{sh("ARGS=\"--yes-always -m x\"\naider $ARGS"), "--yes-always"},
		{sh("args=(\n  '--yes-always'\n  -m x\n)\naider \"${args[@]}\""), "--yes-always"},
		{sh("args=(-m x)\nargs+=(--yes)\naider \"${args[@]}\""), "--yes-always"},
		{shEnv(`aider $FLAGS -m x`, `{FLAGS: "--yes-always,"}`), "--yes-always"},
		{shEnv(`aider -m x`, `{AIDER_YES_ALWAYS: true}`), "AIDER_YES_ALWAYS"},
		{sh(`AIDER_YES_ALWAYS=1 aider -m x`), "AIDER_YES_ALWAYS"},
		{shEnv(`aider -m x`, `{AIDER_YES_ALWAYS: "false"}`), ""},
		{sh(`aider --yes-to-something -m x`), ""},
		{sh(`aider -yx`), ""},
		{sh(`aider --test-cmd "apt-get install -y make" -m x`), ""},
		{sh("sudo apt-get install -y make && aider -m x"), ""},
		{sh("aider -m x\nsudo apt-get install -y make"), ""},
		{sh("OTHER=--yes-always\naider -m x"), ""},
		// Gemini CLI and Qwen Code.
		{sh(`gemini "--yolo" -p x`), "yolo mode"},
		{sh(`gemini '-y' -p x`), "yolo mode"},
		{sh(`gemini --yolo=false -p x`), ""},
		{sh(`gemini -p "run apt-get install -y make first"`), ""},
		{sh(`gemini --approval-mode "yolo" -p x`), "approval mode yolo"},
		{sh(`gemini "--approval-mode" "yolo" -p x`), "approval mode yolo"},
		{sh(`gemini "--approval-mode=yolo" -p x`), "approval mode yolo"},
		{sh("gemini --approval-mode \\\n  yolo -p x"), "approval mode yolo"},
		{sh(`gemini --approval-mode auto_edit -p x`), ""},
		{sh(`gemini --model ${MODEL} --yolo -p x`), "yolo mode"},
		{sh(`gemini --model ${{ vars.MODEL }} --yolo -p x`), "yolo mode"},
		{sh(`gemini $WF_ARGS -p x`), "yolo mode"},
		{sh(`gemini ${{ env.WF_ARGS }} -p x`), "yolo mode"},
		{sh("gemini -p \"$(cat <<'END'\nDon't stop.\nEND\n)\" --yolo"), "yolo mode"},
		{sh("gemini <<<\"hello\"\ngemini --yolo -p x"), "yolo mode"},
		{sh("gemini -p x 2>&1 --yolo | tee log"), "yolo mode"},
		{sh("gemini -p x `\n  --yolo"), "yolo mode"},
		{sh("npx '-y' '@google/gemini-cli' '--yolo'"), "yolo mode"},
		{sh(`npx -y @google/gemini-cli -p x`), ""},
		{"{uses: google-github-actions/run-gemini-cli@v0, with: {settings: '{\"general\": {\"approvalMode\" : \"yolo\"}}'}}", "approval mode yolo"},
		{"{uses: google-github-actions/run-gemini-cli@v0, with: {settings: '{\"tools\": {\"allowed\": [\"run_shell_command\"]}}'}}", "run_shell_command"},
		{"{uses: google-github-actions/run-gemini-cli@v0, with: {prompt: 'Run apt-get install -y make'}}", ""},
		// Claude Code.
		{sh(`claude -p x "--dangerously-skip-permissions"`), "--dangerously-skip-permissions"},
		{sh(`claude --model ${{ vars.MODEL }} --dangerously-skip-permissions -p x`), "--dangerously-skip-permissions"},
		{sh(`claude "--permission-mode" "bypassPermissions" -p x`), "bypassPermissions"},
		{sh("claude --permission-mode \\\n  bypassPermissions -p x"), "bypassPermissions"},
		{sh(`claude -p x --settings "{\"permissions\":{\"defaultMode\":\"bypassPermissions\"}}"`), "bypassPermissions"},
		{sh(`claude -p x --settings "{\"permissions\":{\"allow\":[\"Bash\"]}}"`), "Bash"},
		{sh(`claude '--allowedTools' 'Bash' -p x`), "Bash"},
		{sh(`claude "--allowedTools=Bash,Read" -p x`), "Bash"},
		{sh("claude --allowedTools \\\n  Bash -p x"), "Bash"},
		{sh("TOOLS='Read,Bash'\nclaude --allowedTools \"$TOOLS\" -p x"), "Bash"},
		{sh(`claude --allowedTools Read -p "Use Bash with care"`), ""},
		{sh(`claude --allowedTools "Bash(git log:*)" -p x`), ""},
		{sh(`claude --permission-mode plan -p x`), ""},
		{"{" + claude + ", with: {claude_args: '\"--permission-mode\" \"bypassPermissions\"'}}", "bypassPermissions"},
		{"{" + claude + ", with: {claude_args: \"--permission-mode\\nbypassPermissions\"}}", "bypassPermissions"},
		{"{" + claude + ", with: {claude_args: '[\"--permission-mode\", \"bypassPermissions\"]'}}", "bypassPermissions"},
		{"{" + claude + ", with: {claude_args: [--permission-mode, bypassPermissions]}}", "bypassPermissions"},
		{"{" + claude + ", with: {claude_args: \"--allowedTools\\n  Bash\\n  Read\"}}", "Bash"},
		{"{" + claude + ", with: {claude_args: '[\"--allowedTools\", \"Bash\"]'}}", "Bash"},
		{"{" + claude + ", with: {claude_args: [--allowedTools, Bash]}}", "Bash"},
		{"{" + claude + ", with: {claude_args: '--allowedTools Read', prompt: 'Use Bash and WebFetch'}}", ""},
		{"{" + claude + ", with: {claude_args: '${{ env.CARGS }}'}, env: {CARGS: '--allowedTools Bash'}}", "Bash"},
		// Codex.
		{sh(`codex exec "--sandbox" "danger-full-access" x`), "danger-full-access"},
		{sh(`codex exec -c sandbox_mode="danger-full-access" x`), "danger-full-access"},
		{sh("codex exec '--yolo' x"), "--yolo"},
		{shEnv(`codex exec "${CODEX_ARGS}" x`, `{CODEX_ARGS: --dangerously-bypass-approvals-and-sandbox}`), "--dangerously-bypass-approvals-and-sandbox"},
		{sh(`codex exec --full-auto x`), ""},
		// Copilot CLI.
		{sh(`copilot "--allow-all-tools" -p x`), "all tools allowed"},
		{sh(`copilot '--yolo' -p x`), "all tools allowed"},
		{sh(`copilot --allow-all -p x`), "all tools allowed"},
		{shEnv(`copilot -p x`, `{COPILOT_ALLOW_ALL: "true"}`), "all tools allowed"},
		{sh(`copilot --allow-all-paths -p x`), ""},
		// OpenCode and Cursor.
		{sh(`opencode run "--dangerously-skip-permissions" x`), "--dangerously-skip-permissions"},
		{sh(`opencode run --auto x`), "--auto"},
		{sh(`opencode run --model ${MODEL} '--yolo' x`), "--yolo"},
		{sh(`cursor-agent -p "--force" x`), "--force"},
		{sh(`cursor-agent -p '-f' x`), "--force"},
		{sh(`cursor-agent -p "run rm -f x"`), ""},
	})
}

func TestUnsafeModeLists(t *testing.T) {
	for _, c := range []struct {
		family, text string
		want         bool
	}{
		{"aider", `["aider","--yes-always"]`, true},
		{"aider", `['aider', '-y']`, true},
		{"aider", `[aider, -y]`, true},
		{"aider", "- aider\n- --yes-always", true},
		{"aider", "- aider\n- -y", true},
		{"aider", `--yes-always,`, true},
		{"aider", `{"args":"--yes-always"}`, true},
		{"aider", `["aider","--yes-to-something"]`, false},
		{"aider", `["aider","-m","apt-get install -y make"]`, false},
		{"gemini", `["--yolo"]`, true},
		{"gemini", `["--approval-mode","yolo"]`, true},
		{"gemini", "- --approval-mode\n- yolo", true},
	} {
		for _, in := range []bool{false, true} {
			inputs, args := map[string]value{}, c.text
			if in {
				inputs, args = map[string]value{"args": {Text: c.text}}, ""
			}
			if got := unsafeMode(c.family, inputs, args, nil); (len(got) > 0) != c.want {
				t.Errorf("%s, input %v, %q: %v", c.family, in, c.text, got)
			}
		}
	}
}

// Every command of a script is found, at its own line, whatever stands
// before it.
func TestAgentAfterOtherText(t *testing.T) {
	for script, want := range map[string]int{
		"KEY=${{ secrets.K }} claude -p x":                             0,
		"PROMPT=\"do this\" claude -p x":                               0,
		"\"npx\" \"-y\" \"@anthropic-ai/claude-code\" -p x":            0,
		"timeout ${T:-10m} claude -p x":                                0,
		"bash -euo pipefail -c \"claude -p x\"":                        0,
		"bash '-c' 'claude'":                                           0,
		"grep x <<< done\nclaude -p x":                                 1,
		"echo $((1 << N))\nclaude -p x":                                1,
		"cat <<END-IT\ncodex exec no\nEND-IT\nclaude -p x":             3,
		"cat <<A <<B\ncodex exec no\nA\ncodex exec no\nB\nclaude -p x": 5,
		"# don't do \\\nclaude -p x":                                   1,
		"echo a # it's\nclaude -p x":                                   1,
		"echo it's broken\nclaude -p x":                                1,
		"echo \"two\nlines\"\nclaude -p x":                             2,
		"echo \"$(date\n)\"\nclaude -p x":                              2,
		"x=\"$(claude -p x\n)\"":                                       0,
		"echo 'it' \\\n  && claude -p x":                               0,
	} {
		calls := findCLICalls(script)
		if len(calls) != 1 || calls[0].CLI.Bin != "claude" || calls[0].Line != want {
			t.Errorf("%q: %+v, want claude at %d", script, calls, want)
		}
	}
	for _, script := range []string{"echo \"\nclaude -p x\n\"", "cat <<EOF\nclaude -p x\nEOF", "echo '\n claude -p \"x\"'"} {
		if calls := findCLICalls(script); len(calls) != 0 {
			t.Errorf("%q is text: %+v", script, calls)
		}
	}
}
