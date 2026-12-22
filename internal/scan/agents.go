// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"path"
	"regexp"
	"strings"
)

// agentAction describes a GitHub Action that runs an AI agent or model.
type agentAction struct {
	Repo   string // owner/repo (lower case), matched before "@" or a sub path
	Name   string
	Family string // claude, codex, gemini or other
	// Gated actions refuse to run unless the triggering user has write
	// access, unless an input opens them up.
	Gated bool
	// Tools is false for actions that only call a model and cannot run
	// commands or read files.
	Tools bool
}

var agentActions = []agentAction{
	{"anthropics/claude-code-action", "Claude Code", "claude", true, true},
	{"anthropics/claude-code-base-action", "Claude Code", "claude", false, true},
	{"anthropics/claude-code-security-review", "Claude Code security review", "claude", false, true},
	{"openai/codex-action", "Codex", "codex", true, true},
	{"google-github-actions/run-gemini-cli", "Gemini CLI", "gemini", false, true},
	{"google-gemini/gemini-cli-action", "Gemini CLI", "gemini", false, true},
	{"actions/ai-inference", "GitHub AI Inference", "other", false, false},
	{"qodo-ai/pr-agent", "PR-Agent", "other", false, false},
	{"codium-ai/pr-agent", "PR-Agent", "other", false, false},
	{"coderabbitai/ai-pr-reviewer", "CodeRabbit AI PR reviewer", "other", false, false},
	{"sst/opencode", "OpenCode", "other", false, true},
	{"warpdotdev/oz-agent-action", "Warp agent", "other", false, true},
}

// kryptcodeActions are the KryptCode CI action references. A job that
// runs one before the agent keeps real keys out of the agent's reach.
var kryptcodeActions = []string{"saivineeth147/kryptcode/action"}

func usesRepo(uses string) string {
	u := strings.ToLower(strings.TrimSpace(uses))
	if u == "" || strings.HasPrefix(u, "./") || strings.HasPrefix(u, "docker://") {
		return ""
	}
	u, _, _ = strings.Cut(u, "@")
	return u
}

func matchRepo(uses, repo string) bool {
	u := usesRepo(uses)
	return u == repo || strings.HasPrefix(u, repo+"/")
}

func findAgentAction(uses string) *agentAction {
	for i := range agentActions {
		if matchRepo(uses, agentActions[i].Repo) {
			return &agentActions[i]
		}
	}
	return nil
}

func isKryptcodeAction(uses string) bool {
	for _, r := range kryptcodeActions {
		if matchRepo(uses, r) {
			return true
		}
	}
	return false
}

// agentCLI describes an agent command line tool run from a "run:" step.
type agentCLI struct {
	Bin      string   // command name
	Packages []string // npm or pip package names that run it
	Name     string
	Family   string
	// Skip lists first arguments that do not start an agent session.
	Skip []string
	// Need, if set, lists first arguments one of which must be present
	// (for tools whose agent mode is a sub command).
	Need []string
}

var commonSkip = []string{"--version", "-v", "-V", "--help", "-h", "help", "version", "update", "upgrade", "install", "login", "logout", "auth", "config", "mcp", "doctor", "completion"}

var agentCLIs = []agentCLI{
	{Bin: "claude", Packages: []string{"@anthropic-ai/claude-code"}, Name: "Claude Code", Family: "claude", Skip: append([]string{"setup-token", "migrate-installer", "plugin"}, commonSkip...)},
	{Bin: "codex", Packages: []string{"@openai/codex"}, Name: "Codex", Family: "codex", Skip: append([]string{"apply", "sandbox", "debug"}, commonSkip...)},
	{Bin: "gemini", Packages: []string{"@google/gemini-cli"}, Name: "Gemini CLI", Family: "gemini", Skip: append([]string{"extensions"}, commonSkip...)},
	{Bin: "opencode", Packages: []string{"opencode-ai"}, Name: "OpenCode", Family: "other", Need: []string{"run"}},
	{Bin: "copilot", Packages: []string{"@github/copilot"}, Name: "Copilot CLI", Family: "copilot", Skip: commonSkip},
	{Bin: "cursor-agent", Name: "Cursor agent", Family: "other", Skip: commonSkip},
	{Bin: "aider", Packages: []string{"aider-chat"}, Name: "Aider", Family: "aider", Skip: commonSkip},
	{Bin: "goose", Name: "Goose", Family: "other", Need: []string{"run"}},
	{Bin: "amp", Packages: []string{"@sourcegraph/amp"}, Name: "Amp", Family: "other", Skip: commonSkip},
	{Bin: "qwen", Packages: []string{"@qwen-code/qwen-code"}, Name: "Qwen Code", Family: "gemini", Skip: commonSkip},
	{Bin: "droid", Name: "Factory Droid", Family: "other", Need: []string{"exec"}},
}

// cliCall is an agent command found in a run script.
type cliCall struct {
	CLI  *agentCLI
	Args string // the rest of the command line
	Line int    // line offset inside the script (0 based)
	// CleanEnv is set when "env -i" starts the agent with an empty
	// environment, so only variables set on the command line reach it.
	CleanEnv bool
	Prefix   string // the words before the agent, such as VAR=value
}

var heredocRe = regexp.MustCompile(`<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?`)

// findCLICalls finds agent commands in a shell script. It skips comments
// and here-document bodies, and only looks at words in command position.
func findCLICalls(script string) []cliCall {
	var out []cliCall
	lines := strings.Split(script, "\n")
	var heredocEnd string
	var joined strings.Builder
	start := -1
	for i, raw := range lines {
		if heredocEnd != "" {
			if strings.TrimSpace(raw) == heredocEnd {
				heredocEnd = ""
			}
			continue
		}
		if start < 0 {
			start = i
		}
		trimmed := strings.TrimRight(raw, " \t\r")
		if strings.HasSuffix(trimmed, "\\") {
			joined.WriteString(strings.TrimSuffix(trimmed, "\\"))
			joined.WriteString(" ")
			continue
		}
		joined.WriteString(trimmed)
		logical := joined.String()
		joined.Reset()
		lineNo := start
		start = -1
		if m := heredocRe.FindStringSubmatch(logical); m != nil {
			heredocEnd = m[1]
		}
		out = append(out, callsInLine(logical, lineNo)...)
	}
	return out
}

var entityRe = regexp.MustCompile(`&[A-Za-z]+;|&#[0-9]+;`)

// shellSegments splits a shell line into simple commands at &&, ||, ;,
// |, &, (, ), {, }, $( and backticks, but never inside quotes, so text
// such as a sed pattern or a grep regex is not read as a command. A
// segment that ends in ")" and doesn't follow "(" is a case pattern and
// is dropped.
func shellSegments(line string) []string {
	line = entityRe.ReplaceAllString(line, " ")
	var out []string
	var cur strings.Builder
	var quote byte
	opened := 0 // open ( or $( not yet closed
	flush := func(sep string) {
		seg := cur.String()
		cur.Reset()
		if sep == ")" && opened == 0 {
			return // case pattern
		}
		out = append(out, seg)
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if c == '\\' && quote == '"' && i+1 < len(line) {
				cur.WriteByte(c)
				i++
				cur.WriteByte(line[i])
				continue
			}
			if c == quote {
				quote = 0
			}
			cur.WriteByte(c)
			continue
		}
		switch c {
		case '\\':
			cur.WriteByte(c)
			if i+1 < len(line) {
				i++
				cur.WriteByte(line[i])
			}
		case '\'', '"':
			quote = c
			cur.WriteByte(c)
		case '#':
			if cur.Len() == 0 || strings.HasSuffix(cur.String(), " ") || strings.HasSuffix(cur.String(), "\t") {
				flush("#")
				return out
			}
			cur.WriteByte(c)
		case '$':
			if i+1 < len(line) && line[i+1] == '(' {
				flush("$(")
				opened++
				i++
				continue
			}
			cur.WriteByte(c)
		case '(':
			flush("(")
			opened++
		case ')':
			flush(")")
			if opened > 0 {
				opened--
			}
		case ';', '|', '&', '{', '}', '`':
			flush(string(c))
		default:
			cur.WriteByte(c)
		}
	}
	flush("")
	return out
}

func callsInLine(line string, lineNo int) []cliCall {
	t := strings.TrimSpace(line)
	if t == "" || strings.HasPrefix(t, "#") {
		return nil
	}
	var out []cliCall
	for _, seg := range shellSegments(line) {
		if inner, ok := shellDashC(seg); ok {
			for _, c := range callsInLine(inner, lineNo) {
				out = append(out, c)
			}
			continue
		}
		if c, ok := callInSegment(seg); ok {
			c.Line = lineNo
			out = append(out, c)
		}
	}
	return out
}

// shellDashC returns the script of "bash -c '...'" and the like.
func shellDashC(seg string) (string, bool) {
	f := strings.Fields(seg)
	i := 0
	for i < len(f) && (assignRe.MatchString(f[i]) || wrappers[f[i]]) {
		i++
	}
	if i+1 >= len(f) {
		return "", false
	}
	switch path.Base(f[i]) {
	case "sh", "bash", "zsh", "dash":
	default:
		return "", false
	}
	if f[i+1] != "-c" && f[i+1] != "-lc" && f[i+1] != "-ec" {
		return "", false
	}
	idx := strings.Index(seg, " "+f[i+1]+" ")
	if idx < 0 {
		return "", false
	}
	arg := strings.TrimSpace(seg[idx+len(f[i+1])+2:])
	if len(arg) >= 2 && (arg[0] == '\'' || arg[0] == '"') {
		if end := strings.LastIndexByte(arg, arg[0]); end > 0 {
			return arg[1:end], true
		}
	}
	return "", false
}

var assignRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// wrappers are commands that run the next word as the command.
var wrappers = map[string]bool{"sudo": true, "env": true, "time": true, "nohup": true, "exec": true, "command": true, "then": true, "do": true, "else": true, "!": true, "xargs": true, "stdbuf": true, "script": false}

func callInSegment(seg string) (cliCall, bool) {
	c, ok := callInSegment0(seg)
	if ok {
		f := strings.Fields(seg)
		for k := 0; k+1 < len(f); k++ {
			if strings.Trim(f[k], `"'`) == "env" && (f[k+1] == "-i" || f[k+1] == "--ignore-environment" || f[k+1] == "-") {
				c.CleanEnv = true
			}
		}
		if c.CleanEnv {
			c.Prefix = seg
		}
	}
	return c, ok
}

func callInSegment0(seg string) (cliCall, bool) {
	f := strings.Fields(seg)
	i := 0
	for i < len(f) {
		w := strings.Trim(f[i], `"'`)
		switch {
		case assignRe.MatchString(w):
			i++
		case (w == "command" || w == "type" || w == "which" || w == "hash") && i+1 < len(f) && (strings.HasPrefix(f[i+1], "-v") || strings.HasPrefix(f[i+1], "-V") || w != "command"):
			return cliCall{}, false // looks a command up, doesn't run it
		case wrappers[w] || w == "runuser" || w == "setpriv" || w == "su-exec" || w == "gosu":
			i++
			for i < len(f) && strings.HasPrefix(f[i], "-") {
				// runuser -u USER, setpriv --reuid=... and the like
				if (f[i] == "-u" || f[i] == "-g" || f[i] == "--user") && i+1 < len(f) {
					i++
				}
				i++ // sudo -E, env -i and the like
			}
			if i < len(f) && f[i] == "--" {
				i++
			}
		case w == "timeout":
			i += 2 // timeout DURATION CMD
		case w == "npx" || w == "bunx" || w == "pnpx" || w == "uvx" || w == "pipx":
			i++
			for i < len(f) && strings.HasPrefix(f[i], "-") {
				i++
			}
			if i < len(f) && (f[i] == "run") {
				i++
			}
			return pkgCall(f, i)
		case w == "pnpm" || w == "yarn" || w == "bun" || w == "npm":
			if i+1 < len(f) && (f[i+1] == "dlx" || f[i+1] == "x" || f[i+1] == "exec") {
				i += 2
				for i < len(f) && strings.HasPrefix(f[i], "-") {
					i++
				}
				if i < len(f) && f[i] == "--" {
					i++
				}
				return pkgCall(f, i)
			}
			return cliCall{}, false
		default:
			return binCall(f, i, path.Base(w))
		}
	}
	return cliCall{}, false
}

func pkgCall(f []string, i int) (cliCall, bool) {
	if i >= len(f) {
		return cliCall{}, false
	}
	pkg := strings.Trim(f[i], `"'`)
	if at := strings.LastIndex(pkg, "@"); at > 0 {
		pkg = pkg[:at]
	}
	for k := range agentCLIs {
		for _, p := range agentCLIs[k].Packages {
			if pkg == p {
				return finish(&agentCLIs[k], f[i+1:])
			}
		}
	}
	return binCall(f, i, path.Base(pkg))
}

func binCall(f []string, i int, name string) (cliCall, bool) {
	for k := range agentCLIs {
		if agentCLIs[k].Bin == name {
			return finish(&agentCLIs[k], f[i+1:])
		}
	}
	return cliCall{}, false
}

func finish(c *agentCLI, args []string) (cliCall, bool) {
	first := ""
	if len(args) > 0 {
		first = strings.Trim(args[0], `"'`)
	}
	for _, s := range c.Skip {
		if first == s {
			return cliCall{}, false
		}
	}
	if len(c.Need) > 0 {
		ok := false
		for _, n := range c.Need {
			if first == n {
				ok = true
			}
		}
		if !ok {
			return cliCall{}, false
		}
	}
	return cliCall{CLI: c, Args: strings.Join(args, " ")}, true
}

// unsafeMode looks for settings that let the agent run any command or
// skip its sandbox. text is everything passed to the agent: inputs,
// arguments and settings.
func unsafeMode(family string, inputs map[string]value, args string) []string {
	var why []string
	all := args
	for _, v := range inputs {
		all += "\n" + v.Text
	}
	add := func(cond bool, s string) {
		if cond {
			why = append(why, s)
		}
	}
	lower := strings.ToLower(all)
	switch family {
	case "claude":
		add(strings.Contains(all, "--dangerously-skip-permissions"), "--dangerously-skip-permissions")
		add(bypassPermsRe.MatchString(all), "permission mode bypassPermissions")
		if t := unrestrictedTools(inputs, args); len(t) > 0 {
			why = append(why, "allowed tools include "+strings.Join(t, ", "))
		}
	case "codex":
		add(strings.Contains(all, "--dangerously-bypass-approvals-and-sandbox"), "--dangerously-bypass-approvals-and-sandbox")
		add(strings.Contains(all, "--yolo"), "--yolo")
		add(strings.Contains(lower, "danger-full-access"), "sandbox danger-full-access")
		if v, ok := inputs["safety-strategy"]; ok && strings.TrimSpace(strings.ToLower(v.Text)) == "unsafe" {
			why = append(why, "safety-strategy: unsafe")
		}
	case "gemini":
		add(yoloFlagRe.MatchString(all), "yolo mode")
		add(approvalYoloRe.MatchString(lower), "approval mode yolo")
	case "copilot":
		add(strings.Contains(all, "--allow-all-tools") || strings.Contains(all, "--allow-all") || strings.Contains(all, "--yolo"), "all tools allowed")
	case "aider":
		add(strings.Contains(all, "--yes-always") || yoloFlagRe.MatchString(all), "--yes-always")
	default:
		add(strings.Contains(all, "--dangerously-skip-permissions"), "--dangerously-skip-permissions")
		add(strings.Contains(all, "--yolo"), "--yolo")
	}
	return why
}

var (
	bypassPermsRe  = regexp.MustCompile(`(?i)(--permission-mode[= ]+["']?bypassPermissions|"?defaultMode"?\s*:\s*"?bypassPermissions)`)
	yoloFlagRe     = regexp.MustCompile(`(^|\s)(--yolo|-y|--yes-always)(\s|$|=)`)
	approvalYoloRe = regexp.MustCompile(`--approval-mode[= ]+["']?yolo|"?approvalmode"?\s*:\s*"?yolo`)
	toolTokenRe    = regexp.MustCompile(`(?:^|[\s,"'\[])(Bash|WebFetch)(\((\*|:\*)?\))?(?:$|[\s,"'\]])`)
)

var (
	allowedToolsFlagRe = regexp.MustCompile(`(?i)--allowed-?tools[= ]+((?:[^-\n]|-[^-\n])*)`)
	allowListRe        = regexp.MustCompile(`"allow"\s*:\s*\[[^\]]*\]`)
)

// unrestrictedTools finds Claude Code tool grants with no limits: Bash
// alone or Bash(*), and WebFetch with no domain. Only tool lists count,
// not prompts that mention a tool.
func unrestrictedTools(inputs map[string]value, args string) []string {
	var lists []string
	for k, v := range inputs {
		if strings.EqualFold(k, "allowed_tools") {
			lists = append(lists, v.Text)
		}
	}
	all := args
	for _, v := range inputs {
		all += "\n" + v.Text
	}
	for _, m := range allowedToolsFlagRe.FindAllStringSubmatch(all, -1) {
		lists = append(lists, m[1])
	}
	lists = append(lists, allowListRe.FindAllString(all, -1)...)
	var out []string
	seen := map[string]bool{}
	for _, l := range lists {
		for _, m := range toolTokenRe.FindAllStringSubmatch(" "+l+" ", -1) {
			if name := m[1] + m[2]; !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	return out
}
