// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"regexp"
	"strings"
)

// optSep stands between an option and its value: white space or =, and the
// quotes, commas, brackets and dashes of a shell, JSON or YAML list.
const optSep = `(?:[\s=,"'\[\]\\]|-\s)+`

var (
	bypassPermsRe  = regexp.MustCompile(`(?i)(--permission-?mode` + optSep + `bypassPermissions|defaultMode["']?\s*:\s*["']?bypassPermissions)`)
	approvalYoloRe = regexp.MustCompile(`(?i)(--approval-?mode` + optSep + `yolo|approvalMode["']?\s*:\s*["']?yolo)`)
	readOnlyRe     = regexp.MustCompile(`(?i)read-only|--permission-?mode` + optSep + `plan`)
	excludeEnvRe   = regexp.MustCompile(`--exclude-env` + optSep + `([A-Za-z0-9_,]+)`)
	toolTokenRe    = regexp.MustCompile(`(?:^|[\s,"'\[])(Bash|WebFetch)(\((\*|:\*)?\))?(?:$|[\s,"'\]])`)
	allowedToolsRe = regexp.MustCompile(`(?i)^--allowed-?tools(?:=(.*))?$`)
	allowListRe    = regexp.MustCompile(`"allow"\s*:\s*\[[^\]]*\]`)
)

// geminiShellRe finds Gemini CLI's shell tool, under its new or old name
// and with no command after it, in tools.allowed (allowedTools in older
// versions). The file may hold comments, so it isn't read as JSON.
var geminiShellRe = regexp.MustCompile(`"allowed(?:Tools)?"\s*:\s*\[[^\]]*"(?:run_shell_command|ShellTool)"`)

// unescape turns \" into " and the written-out \n of a string into a space,
// so that JSON inside a string reads like JSON.
var unescape = strings.NewReplacer(`\"`, `"`, `\'`, `'`, `\n`, " ", `\r`, " ", `\t`, " ")

// unsafeMode looks for settings that let the agent run any command or
// skip its sandbox: in its inputs, its command line and, through env, its
// environment.
func unsafeMode(family string, inputs map[string]value, args string, env func(string) []string) []string {
	var why []string
	texts := []string{unescape.Replace(args), unescape.Replace(unglue(args))}
	for _, v := range byName(inputs) {
		texts = append(texts, unescape.Replace(v.Text))
	}
	all := strings.Join(texts, "\n")
	add := func(cond bool, s string) {
		if cond {
			why = append(why, s)
		}
	}
	long := func(names ...string) {
		for _, n := range names {
			add(hasFlag(all, n), n)
		}
	}
	// A short option is common in text and in other programs' commands, so
	// it counts only as a word of its own.
	short := func(name string) bool {
		if hasWord(optionWords(args), name) {
			return true
		}
		for k, v := range byName(inputs) {
			if k != "prompt" && hasWord(optionWords(v.Text), name) {
				return true
			}
		}
		return false
	}
	switch family {
	case "claude":
		long("--dangerously-skip-permissions")
		add(bypassPermsRe.MatchString(all), "permission mode bypassPermissions")
		if t := unrestrictedTools(inputs, args); len(t) > 0 {
			why = append(why, "allowed tools include "+strings.Join(t, ", "))
		}
	case "codex":
		long("--dangerously-bypass-approvals-and-sandbox", "--yolo")
		add(strings.Contains(strings.ToLower(all), "danger-full-access"), "sandbox danger-full-access")
		if v, ok := inputs["safety-strategy"]; ok && strings.TrimSpace(strings.ToLower(v.Text)) == "unsafe" {
			why = append(why, "safety-strategy: unsafe")
		}
	case "gemini":
		add(hasFlag(all, "--yolo") || short("-y"), "yolo mode")
		add(approvalYoloRe.MatchString(all), "approval mode yolo")
		add(geminiShellRe.MatchString(all), "tools.allowed includes run_shell_command with no limit")
	case "copilot":
		add(hasFlag(all, "--allow-all-tools") || hasFlag(all, "--allow-all") || hasFlag(all, "--yolo") || envOn(env, "COPILOT_ALLOW_ALL"), "all tools allowed")
	case "aider":
		// Aider takes any clear start of a flag, so --yes is --yes-always.
		yes := short("-y")
		for n := len("--yes"); n <= len("--yes-always"); n++ {
			yes = yes || hasFlag(all, "--yes-always"[:n])
		}
		add(yes, "--yes-always")
		add(envOn(env, "AIDER_YES_ALWAYS"), "AIDER_YES_ALWAYS")
	case "opencode":
		long("--dangerously-skip-permissions", "--yolo", "--auto")
	case "cursor":
		long("--yolo")
		add(hasFlag(all, "--force") || short("-f"), "--force")
	default:
		long("--dangerously-skip-permissions", "--yolo")
	}
	return why
}

func optionRune(c byte) bool {
	return c == '-' || c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// hasFlag reports whether text holds the option name and not a longer one,
// whatever quotes, brackets or commas stand around it. name=false is off.
func hasFlag(text, name string) bool {
	for i := 0; ; {
		j := strings.Index(text[i:], name)
		if j < 0 {
			return false
		}
		start, end := i+j, i+j+len(name)
		i = end
		if start > 0 && optionRune(text[start-1]) || end < len(text) && optionRune(text[end]) {
			continue
		}
		if v, ok := strings.CutPrefix(text[end:], "="); ok && strings.HasPrefix(strings.ToLower(strings.TrimLeft(v, `"'`)), "false") {
			continue
		}
		return true
	}
}

func hasWord(words []string, name string) bool {
	for _, w := range words {
		if v, ok := strings.CutPrefix(w, name); ok && (v == "" || v[0] == '=' && !strings.EqualFold(v, "=false")) {
			return true
		}
	}
	return false
}

// optionWords splits a command line, or a JSON or YAML list of its words,
// into words with no quotes, commas or brackets around them. Quoted text
// with a space in it stays one word, unless it starts like an option.
func optionWords(text string) []string {
	const around = "\"'`[]{},;$"
	var out []string
	raw, plain := splitWords(text)
	for i, w := range plain {
		w = strings.Trim(unescape.Replace(w), around)
		if w == "" || w == "-" {
			continue
		}
		if !strings.ContainsAny(w, " \t\n") {
			for _, p := range strings.Split(w, ",") {
				if p = strings.Trim(p, around); p != "" {
					out = append(out, p)
				}
			}
			continue
		}
		if w[0] == '-' && len(w) < len(raw[i]) {
			out = append(out, optionWords(w)...)
			continue
		}
		out = append(out, w)
	}
	return out
}

// unrestrictedTools finds Claude Code tool grants with no limits: Bash
// alone or Bash(*), and WebFetch with no domain. Only tool lists count,
// not prompts that mention a tool.
func unrestrictedTools(inputs map[string]value, args string) []string {
	var lists []string
	from := func(text string) {
		on := false
		for _, w := range optionWords(text) {
			if m := allowedToolsRe.FindStringSubmatch(w); m != nil {
				on = true
				w = m[1]
			} else if w[0] == '-' {
				on = false
			}
			if on {
				lists = append(lists, w)
			}
		}
		lists = append(lists, allowListRe.FindAllString(unescape.Replace(text), -1)...)
	}
	from(args)
	for k, v := range byName(inputs) {
		if strings.EqualFold(k, "allowed_tools") {
			lists = append(lists, v.Text)
		}
		from(v.Text)
	}
	// Two names can share the separator between them.
	double := strings.NewReplacer(",", " , ", " ", "  ", "\n", "\n\n", `"`, `""`, "'", "''")
	var out []string
	seen := map[string]bool{}
	for _, l := range lists {
		for _, m := range toolTokenRe.FindAllStringSubmatch(double.Replace(l), -1) {
			if name := m[1] + m[2]; !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	return out
}

// envOn reports whether a variable that switches an option on is set so.
func envOn(env func(string) []string, name string) bool {
	if env == nil {
		return false
	}
	for _, v := range env(name) {
		switch strings.ToLower(strings.Trim(strings.TrimSpace(v), `"'`)) {
		case "1", "true", "yes", "on":
			return true
		}
	}
	return false
}

var (
	arrayRe  = regexp.MustCompile(`["']?\$\{([A-Za-z_][A-Za-z0-9_]*)\[[@*]\]\}["']?`)
	varRe    = regexp.MustCompile(`\$(?:env:)?([A-Za-z_][A-Za-z0-9_]*)|\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)[^}]*\}|\$\{\{\s*env\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}`)
	setVarRe = regexp.MustCompile(`(?m)(?:^|[\s;&|(:])([A-Za-z_][A-Za-z0-9_]*)\+?=`)
)

// maxExpand is how much text filling in the variables may add to a command
// line, and the most that is read of one value.
const maxExpand = 64 << 10

// maxStepExpand is the same for all the agents that one step starts.
const maxStepExpand = 4 << 20

// envOf gives every value a variable can have in an agent's step: from
// env: and from the assignments in its script.
func envOf(ag *agentStep, wf *workflow, j *job) func(string) []string {
	set := map[string][]string{}
	for _, m := range []map[string]value{ag.Step.Env, j.Env, wf.Env} {
		for k, v := range byName(m) {
			if len(set[k]) == 0 { // the nearest env: wins
				set[k] = []string{v.Text}
			}
		}
	}
	seen := map[string]bool{}
	assign := func(name, v string) {
		if k := name + "=" + v; !seen[k] {
			seen[k] = true
			set[name] = append(set[name], v)
		}
	}
	run := ag.Step.Run
	tries := maxOpen // for values whose quotes or brackets never close
	for _, m := range setVarRe.FindAllStringSubmatchIndex(run, -1) {
		name, rest := run[m[2]:m[3]], run[m[1]:]
		if rest == "" || strings.IndexByte(" \t\r\n", rest[0]) >= 0 {
			continue
		}
		if tries <= 0 {
			rest, _, _ = strings.Cut(rest, "\n")
		}
		rest = rest[:min(len(rest), maxExpand)]
		if list, ok := strings.CutPrefix(rest, "("); ok {
			end := matchSubst(list, 0, '(')
			if end == len(list) {
				tries--
			}
			assign(name, list[:end])
			continue
		}
		end, closed := wordEnd(rest)
		if !closed {
			tries--
		}
		assign(name, strings.Trim(rest[:end], `"'`))
	}
	return func(name string) []string { return set[name] }
}

// expand fills in the variables of a command line or input whose values
// the workflow shows. The others stay as they are, and so do all that would
// make the text longer by more than maxExpand or than what is left for the
// step.
func expand(text string, env func(string) []string, left *int) string {
	quote := strings.NewReplacer(`\`, `\\`, `"`, `\"`, `'`, `\'`)
	room := min(maxExpand, *left)
	defer func(all int) { *left -= all - room }(room)
	fill := func(text string, re *regexp.Regexp, change func(string) string) string {
		type value struct {
			text string
			ok   bool
		}
		values := map[string]value{}
		return re.ReplaceAllStringFunc(text, func(m string) string {
			name := strings.Join(re.FindStringSubmatch(m)[1:], "")
			v, seen := values[name]
			if !seen {
				v.text, v.ok = joinUpTo(env(name), maxExpand)
				v.text = change(v.text)
				values[name] = v
			}
			longer := max(0, len(v.text)-len(m))
			if !v.ok || longer > room {
				return m
			}
			room -= longer
			return v.text
		})
	}
	for range 3 { // a variable that holds variables
		next := fill(text, arrayRe, func(v string) string { return v })
		next = fill(next, varRe, quote.Replace)
		if next == text {
			break
		}
		text = next
	}
	return text
}

// joinUpTo joins those values of a variable that fit into limit, and says
// whether there are any.
func joinUpTo(values []string, limit int) (string, bool) {
	var fit []string
	for _, v := range values {
		if len(v) < limit {
			fit = append(fit, v)
			limit -= len(v) + 1
		}
	}
	return strings.Join(fit, " "), len(fit) > 0
}
