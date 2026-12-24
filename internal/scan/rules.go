// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// startClass says who can start a workflow event on a public repository.
type startClass int

const (
	startTrusted    startClass = iota // only people with write access
	startMaintainer                   // a maintainer acts, on text an outsider wrote
	startForkPR                       // anyone, but fork runs get no secrets
	startOutsider                     // anyone, and the run has secrets
)

// Event types an outsider cannot cause; a trigger limited to these is
// started by someone with triage access or more.
var maintainerTypes = map[string]bool{
	"labeled": true, "unlabeled": true, "assigned": true, "unassigned": true,
	"milestoned": true, "demilestoned": true, "pinned": true, "unpinned": true,
	"locked": true, "unlocked": true, "transferred": true, "review_requested": true,
	"review_request_removed": true, "enqueued": true, "dequeued": true,
	"auto_merge_enabled": true, "auto_merge_disabled": true, "category_changed": true,
	"answered": true, "unanswered": true,
}

func classify(t trigger) startClass {
	if t.Upstream != nil {
		return *t.Upstream
	}
	switch t.Event {
	case "issues", "discussion", "pull_request_target":
		if len(t.Types) > 0 {
			all := true
			for _, ty := range t.Types {
				if !maintainerTypes[ty] {
					all = false
				}
			}
			if all {
				return startMaintainer
			}
		}
		return startOutsider
	case "issue_comment", "discussion_comment", "pull_request_review", "pull_request_review_comment", "workflow_run", "fork", "watch":
		return startOutsider
	case "pull_request":
		return startForkPR
	}
	return startTrusted
}

// untrustedText reports whether the event carries text an outsider wrote.
func untrustedText(event string) bool {
	switch event {
	case "issues", "issue_comment", "discussion", "discussion_comment", "pull_request_target",
		"pull_request_review", "pull_request_review_comment", "workflow_run", "pull_request":
		return true
	}
	return false
}

// untrustedTrigger is untrustedText for a trigger: a workflow_run that
// follows only trusted runs carries no outsider text.
func untrustedTrigger(t trigger) bool {
	if t.Event == "workflow_run" && t.Upstream != nil && *t.Upstream == startTrusted {
		return false
	}
	return untrustedText(t.Event)
}

// trustedRun reports whether a gate means the run never carries
// outsiders' text: it doesn't run for the event, or only after a trusted
// run such as a push.
func trustedRun(why string) bool {
	return strings.HasPrefix(why, "does not run") || strings.HasPrefix(why, "runs only after a ") || strings.HasPrefix(why, "runs only in ")
}

// prTriggers are events where "@dependabot recreate" or similar can make
// Dependabot the actor of a run.
var prTriggers = map[string]bool{"pull_request": true, "pull_request_target": true, "pull_request_review_comment": true, "pull_request_review": true, "issue_comment": true}

// context is what a job runs with: its triggers and, for reusable
// workflows, what the caller passed in.
type context struct {
	Triggers   []trigger
	CallerJob  *job
	CallerWF   *workflow
	SecretsAll bool              // every repository secret is available
	Secrets    map[string]string // secrets passed by name (reusable workflows) -> what the caller passed
	Unknown    bool              // workflow_call with no caller in this repo
	// Dispatched is set for the context of a run another workflow sends
	// with workflow_dispatch; its findings are unclear, since the inputs
	// and whether the dispatch happens depend on that workflow at run time.
	Dispatched string
}

type agentStep struct {
	Index    int
	Step     *step
	Name     string
	Family   string
	Tools    bool
	Action   *agentAction
	CLI      *cliCall
	Inputs   map[string]value // with: for actions
	Args     string           // command line for CLIs
	Line     int
	Writable bool
}

var (
	cloudAuthActions = map[string]string{
		"google-github-actions/auth":            "a Google Cloud credentials file",
		"aws-actions/configure-aws-credentials": "AWS credentials",
		"azure/login":                           "Azure credentials",
		"docker/login-action":                   "a Docker registry login (~/.docker/config.json)",
		"webfactory/ssh-agent":                  "an SSH key in the agent socket",
		"shimataro/ssh-key-action":              "an SSH key file",
		"hashicorp/vault-action":                "secrets from Vault",
	}
	gateActions = []string{
		"actions-cool/check-user-permission", "prince-chrismc/check-actor-permissions-action",
		"sushichop/action-repository-permission", "lannonbr/repo-permission-check-action",
		"thehanimo/pr-title-checker",
	}
	permAPIRe     = regexp.MustCompile(`collaborators/(?:\$\{\{[^}]*\}\}|\$\{?[\w]+\}?|[^\s/]+)/permission|/members/|teams/(?:\$\{\{[^}]*\}\}|[^\s/])+/memberships/`)
	githubEnvRe   = regexp.MustCompile(`GITHUB_ENV|GITHUB_PATH`)
	prCheckoutRe  = regexp.MustCompile(`(?i)gh\s+pr\s+checkout|git\s+fetch\s+[^\n]*pull/|refs/pull/`)
	headRefExprRe = regexp.MustCompile(`(?i)pull_request\.head\.(sha|ref)|github\.head_ref|workflow_run\.head_(sha|branch)|refs/pull/|head\.repo\.full_name`)
	evalRe        = regexp.MustCompile(`\beval\b|\b(ba|z)?sh\s+-c\b|\bsource\b|^\s*\.\s`)
	tokenKeyRe    = regexp.MustCompile(`(?i)^(github[_-]token|gh[_-]token|token|github[_-]pat|gh[_-]pat)$`)
)

// analyzer checks one repository.
type analyzer struct {
	repo     string // owner/name when known, for github.repository tests
	root     string
	findings []Finding
	notes    []string
	notRead  []Unread
	wanted   map[string]bool // the paths in notRead
	agents   int
	readFile func(string) ([]byte, error)
}

// gateFor is gateFor with the repository's name, when known.
func (a *analyzer) gateFor(cond string, gateSteps map[string]bool, event string) (bool, string) {
	k, why := evalGateRepo(cond, gateSteps, event, a.repo)
	return k != gateOpen, why
}

func (a *analyzer) add(f Finding) {
	a.findings = append(a.findings, f)
}

// expandSteps replaces local composite actions with their steps.
func (a *analyzer) expandSteps(wf *workflow, steps []step, depth int, seen map[string]bool) []step {
	var out []step
	for i := range steps {
		s := steps[i]
		if !strings.HasPrefix(s.Uses, "./") {
			out = append(out, s)
			continue
		}
		used := fmt.Sprintf("%s:%d", wf.Path, s.Line)
		if depth > 4 {
			a.unread(path.Clean(s.Uses), used, "local actions are followed five levels deep")
			out = append(out, s)
			continue
		}
		dir, ok := a.localPath(s.Uses)
		if !ok {
			a.unread(s.Uses, used, "it is outside the repository")
			out = append(out, s)
			continue
		}
		if seen[dir] {
			out = append(out, s)
			continue
		}
		var src []byte
		var actPath string
		var readErr error
		for _, name := range []string{"action.yml", "action.yaml"} {
			b, err := a.readFile(joinRel(dir, name))
			if err == nil {
				src, actPath = b, joinRel(dir, name)
				break
			}
			if readErr == nil || errors.Is(readErr, fs.ErrNotExist) {
				readErr = err
			}
		}
		if actPath == "" {
			a.unread(joinRel(dir, "action.yml"), used, whyUnread(readErr))
			out = append(out, s)
			continue
		}
		inner, err := parseAction(src)
		if err != nil {
			a.unread(actPath, used, "it is not an action file that can be parsed")
		}
		if err != nil || inner == nil {
			out = append(out, s)
			continue
		}
		seen2 := map[string]bool{dir: true}
		for k := range seen {
			seen2[k] = true
		}
		inner = a.expandSteps(wf, inner, depth+1, seen2)
		for k := range inner {
			in := inner[k]
			in.Via = fmt.Sprintf("%s (from %s:%d)", actPath, wf.Path, s.Line)
			in.With = substInputs(in.With, s.With)
			in.Env = substInputs(in.Env, s.With)
			in.Run = substText(in.Run, s.With)
			if s.If != "" {
				if in.If == "" {
					in.If = s.If
				} else {
					in.If = "(" + strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(s.If), "${{"), "}}") + ") && (" + strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(in.If), "${{"), "}}") + ")"
				}
			}
			for k2, v := range s.Env {
				if _, ok := in.Env[k2]; !ok {
					if in.Env == nil {
						in.Env = map[string]value{}
					}
					in.Env[k2] = v
				}
			}
			in.Line, in.File = s.Line, s.File
			out = append(out, in)
		}
	}
	return out
}

var inputRefRe = regexp.MustCompile(`\$\{\{\s*inputs\s*\.\s*([A-Za-z0-9_-]+)\s*\}\}`)

func substText(s string, with map[string]value) string {
	return inputRefRe.ReplaceAllStringFunc(s, func(m string) string {
		k := inputRefRe.FindStringSubmatch(m)[1]
		if v, ok := with[k]; ok {
			return v.Text
		}
		return m
	})
}

func substInputs(m, with map[string]value) map[string]value {
	out := map[string]value{}
	for k, v := range m {
		out[k] = value{Text: substText(v.Text, with), Line: v.Line}
	}
	return out
}

// toolInputs turns on tools for actions that otherwise only call a
// model: an MCP server gives the model tools backed by its token.
func toolInputs(with map[string]value) bool {
	for k, v := range byName(with) {
		lk, lv := strings.ToLower(k), strings.ToLower(strings.TrimSpace(v.Text))
		if !strings.Contains(lk, "mcp") && !strings.Contains(lk, "tool") {
			continue
		}
		if lv == "" || lv == "false" || lv == "'false'" || lv == `"false"` || lv == "0" || lv == "none" || lv == "[]" {
			continue
		}
		return true
	}
	return false
}

func findAgents(steps []step) []agentStep {
	var out []agentStep
	for i := range steps {
		s := &steps[i]
		if act := findAgentAction(s.Uses); act != nil {
			as := agentStep{Index: i, Step: s, Name: act.Name, Family: act.Family, Tools: act.Tools || toolInputs(s.With), Action: act, Inputs: s.With, Line: s.Line}
			as.Writable = !readOnlyRe.MatchString(s.With["sandbox"].Text+" "+s.With["permission-profile"].Text+" "+s.With["claude_args"].Text+" "+s.With["codex-args"].Text) || s.With["safety-strategy"].Text == "read-only"
			if s.With["safety-strategy"].Text == "read-only" {
				as.Writable = false
			}
			out = append(out, as)
			continue
		}
		if s.Run == "" {
			continue
		}
		for _, c := range findCLICalls(s.Run) {
			line := s.Line
			if s.RunLine > 0 && s.Via == "" {
				line = s.RunLine + c.Line
				if strings.Contains(s.Run, "\n") {
					line++ // block scalars start on the next line
				}
			}
			as := agentStep{Index: i, Step: s, Name: c.CLI.Name, Family: c.CLI.Family, Tools: true, CLI: &c, Args: c.Args, Line: line, Inputs: map[string]value{}}
			as.Writable = !readOnlyRe.MatchString(c.Args)
			out = append(out, as)
		}
	}
	return out
}

// reach is what an agent step can get at.
type reach struct {
	Secrets    []string
	AllSecrets bool
	Token      string // description of the GITHUB_TOKEN, if reachable
	TokenWrite bool
	TokenKnown bool
	TokenWeak  bool // can only write comments, labels and statuses
	OIDC       bool
	CredFiles  []string
	Kryptcode  bool
	// Proxied secrets are used for the agent by a proxy it can't read,
	// so a hijacked agent can spend them but not steal them.
	Proxied []string
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// sensitive is true when the agent can reach anything worth stealing.
func (r reach) sensitive() bool {
	return r.strong() || r.Token != "" && r.TokenWrite
}

// strong leaves out a token that can only comment or label.
func (r reach) strong() bool {
	return len(r.Secrets) > 0 || r.AllSecrets || r.Token != "" && (r.TokenWrite && !r.TokenWeak || !r.TokenKnown) || r.OIDC || len(r.CredFiles) > 0
}

func (r reach) list() []string {
	var out []string
	if r.AllSecrets {
		out = append(out, "every repository secret")
	}
	for _, s := range r.Secrets {
		out = append(out, "secret "+s)
	}
	if r.Token != "" {
		out = append(out, r.Token)
	}
	if r.OIDC {
		out = append(out, "OIDC tokens (id-token: write)")
	}
	out = append(out, r.CredFiles...)
	return out
}

func (a *analyzer) reachOf(wf *workflow, j *job, steps []step, ag agentStep, ctx context, perms permissions) reach {
	var r reach
	var texts []string
	// Proxied inputs: codex-action hands its API key to a proxy, and the
	// agent can't read it unless the safety strategy is read-only or
	// unsafe (or the runner is Windows, where it can't drop privileges).
	proxied := map[string]bool{}
	if ag.Action != nil && ag.Action.Repo == "openai/codex-action" {
		st := strings.ToLower(strings.TrimSpace(ag.Inputs["safety-strategy"].Text))
		ro := strings.ToLower(j.RunsOn)
		if (st == "" || st == "drop-sudo" || st == "unprivileged-user") && ro != "" && !strings.Contains(ro, "windows") && !strings.Contains(ro, "${{") {
			for k := range ag.Inputs {
				if strings.Contains(k, "api-key") || k == "openai-api-key" {
					proxied[k] = true
				}
			}
		}
	}
	// gh-aw's firewall keeps the variables in --exclude-env out of the
	// agent's container.
	excluded := map[string]bool{}
	if ag.CLI != nil {
		for _, m := range excludeEnvRe.FindAllStringSubmatch(ag.Step.Run, -1) {
			for _, n := range strings.Split(m[1], ",") {
				excluded[strings.Trim(strings.TrimSpace(n), `"'`)] = true
			}
		}
	}
	var proxNames []string
	for _, m := range []map[string]value{wf.Env, j.Env, ag.Step.Env} {
		for k, v := range byName(m) {
			if excluded[k] {
				n, _ := secretNames(v.Text)
				proxNames = append(proxNames, n...)
				continue
			}
			texts = append(texts, v.Text)
		}
	}
	if ag.Action != nil {
		for k, v := range byName(ag.Step.With) {
			if proxied[k] {
				n, _ := secretNames(v.Text)
				proxNames = append(proxNames, n...)
				continue
			}
			texts = append(texts, v.Text)
		}
	}
	checkoutPersists := false
	for i := 0; i < ag.Index; i++ {
		s := &steps[i]
		if s.Run != "" && githubEnvRe.MatchString(s.Run) {
			texts = append(texts, s.Run)
		}
		if desc, ok := cloudAuthActions[usesRepo(s.Uses)]; ok {
			r.CredFiles = append(r.CredFiles, fmt.Sprintf("%s from %q", desc, s.label()))
		}
		if matchRepo(s.Uses, "actions/checkout") && strings.ToLower(strings.TrimSpace(s.With["persist-credentials"].Text)) != "false" {
			if k := s.With["ssh-key"].Text; k != "" {
				r.CredFiles = append(r.CredFiles, fmt.Sprintf("the SSH key saved by %q", s.label()))
			}
			if t := s.With["token"].Text; t != "" {
				if names, _ := secretNames(t); len(names) > 0 {
					r.CredFiles = append(r.CredFiles, fmt.Sprintf("secret %s saved in .git/config by %q", names[0], s.label()))
				}
			}
			checkoutPersists = true
		}
		if isKryptcodeAction(s.Uses) {
			r.Kryptcode = true
		}
	}
	var names []string
	for _, t := range texts {
		n, all := secretNames(t)
		names = append(names, n...)
		r.AllSecrets = r.AllSecrets || all
		if refsToken(t) {
			r.Token = "GITHUB_TOKEN"
		}
	}
	// In a reusable workflow, only secrets the caller passed exist.
	if !ctx.SecretsAll {
		var kept []string
		for _, n := range names {
			if from, ok := ctx.Secrets[n]; ok {
				if from != "" && from != n {
					n += " (" + from + " from the caller)"
				}
				kept = append(kept, n)
			}
		}
		names = kept
		if r.AllSecrets && len(ctx.Secrets) == 0 {
			r.AllSecrets = false
		}
	}
	r.Secrets = uniq(names)
	// A model call with no tools can't read anything: the action uses
	// the key and token itself, so they count as proxied.
	if ag.Action != nil && !ag.Tools {
		proxNames = append(proxNames, r.Secrets...)
		r.Secrets, r.AllSecrets, r.CredFiles = nil, false, nil
	}
	for _, n := range uniq(proxNames) {
		if !contains(r.Secrets, n) {
			r.Proxied = append(r.Proxied, n)
		}
	}
	// Agent actions take the workflow token by default (codex-action
	// doesn't pass it on), and a checkout that keeps its credentials
	// leaves it in .git/config.
	if ag.Action != nil && ag.Action.Repo != "openai/codex-action" && ag.Tools || checkoutPersists {
		r.Token = "GITHUB_TOKEN"
	}
	if ag.Action != nil && !ag.Tools {
		r.Token = "" // the action uses the token itself; the model can't
	}
	if r.Token != "" {
		w, known := perms.write()
		r.TokenWrite, r.TokenKnown = w, known
		r.TokenWeak = w && !perms.strongWrite()
		switch {
		case !known:
			r.Token = "GITHUB_TOKEN (no permissions block, so the repository default applies, which may be write)"
		case w:
			r.Token = "GITHUB_TOKEN with " + strings.Join(perms.writeScopes(), ", ")
		default:
			r.Token = "read-only GITHUB_TOKEN"
		}
	}
	if perms.Set && (perms.All == "write-all" || perms.Scopes["id-token"] == "write") {
		r.OIDC = ag.Tools // a model with no tools can't ask for a token
	}
	return r
}

func effectivePerms(wf *workflow, j *job, ctx context) permissions {
	if j.Perms.Set {
		return j.Perms
	}
	if wf.Perms.Set {
		return wf.Perms
	}
	if ctx.CallerJob != nil {
		if ctx.CallerJob.Perms.Set {
			return ctx.CallerJob.Perms
		}
		return ctx.CallerWF.Perms
	}
	return permissions{}
}

// builtinGate reports whether an agent action's own check on the
// triggering user is still on, and why not if it was turned off.
func builtinGate(ag agentStep, triggers []trigger) (on bool, opened string) {
	if ag.Action == nil || !ag.Action.Gated {
		return false, ""
	}
	in := ag.Inputs
	hasPR := false
	for _, t := range triggers {
		if prTriggers[t.Event] {
			hasPR = true
		}
	}
	star := func(k string) bool {
		v := strings.TrimSpace(in[k].Text)
		return v == "*" || v == "'*'" || v == `"*"` || strings.Contains(v, `"*"`) || listHas(v, "*")
	}
	dependabot := func(k string) bool {
		return strings.Contains(strings.ToLower(in[k].Text), "dependabot")
	}
	switch ag.Action.Repo {
	case "anthropics/claude-code-action":
		switch {
		case star("allowed_non_write_users"):
			return false, `allowed_non_write_users: "*" lets any GitHub user trigger it`
		case star("allowed_bots"):
			return false, `allowed_bots: "*" lets any GitHub App trigger it, and anyone can make an App`
		case hasPR && dependabot("allowed_bots"):
			return false, "allowed_bots includes Dependabot, and anyone can make Dependabot the actor of a run with an \"@dependabot recreate\" comment"
		}
	case "openai/codex-action":
		switch {
		case star("allow-users"):
			return false, `allow-users: "*" lets any GitHub user trigger it`
		case strings.EqualFold(strings.TrimSpace(in["allow-bots"].Text), "true"):
			why := "allow-bots: true lets bot accounts skip the write-access check, and anyone can make a GitHub App"
			if hasPR {
				why += " or make Dependabot the actor of a run"
			}
			return false, why
		case hasPR && dependabot("allow-bot-users"):
			return false, "allow-bot-users includes Dependabot, and anyone can make Dependabot the actor of a run"
		}
	}
	return true, ""
}

func listHas(v, item string) bool {
	for _, p := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == '\n' || r == '[' || r == ']' || r == ' ' || r == '-' }) {
		if strings.Trim(p, `"' `) == item {
			return true
		}
	}
	return false
}

func agentTexts(ag agentStep, wf *workflow, j *job) []value {
	var out []value
	if ag.Action != nil {
		for k, v := range byName(ag.Inputs) {
			if strings.Contains(strings.ToLower(k), "token") || strings.Contains(strings.ToLower(k), "key") {
				continue
			}
			out = append(out, v)
		}
		return out
	}
	out = append(out, value{Text: ag.Step.Run, Line: ag.Line})
	// Environment variables the command can read.
	for _, m := range []map[string]value{ag.Step.Env, j.Env, wf.Env} {
		for k, v := range byName(m) {
			if strings.Contains(ag.Step.Run, "$"+k) || strings.Contains(ag.Step.Run, "${"+k) {
				out = append(out, v)
			}
		}
	}
	return out
}

// injections finds outsider text placed straight into what the agent reads
// as its instructions, directly or through an env variable.
func injections(ag agentStep, wf *workflow, j *job) []string {
	var out []string
	for _, v := range agentTexts(ag, wf, j) {
		out = append(out, tainted(v.Text)...)
	}
	if ag.Action != nil {
		for _, v := range byName(ag.Inputs) {
			for _, m := range envRefRe.FindAllStringSubmatch(v.Text, -1) {
				for _, e := range []map[string]value{ag.Step.Env, j.Env, wf.Env} {
					if ev, ok := e[m[1]]; ok {
						for _, t := range tainted(ev.Text) {
							out = append(out, "env."+m[1]+" = "+t)
						}
					}
				}
			}
		}
	}
	return uniq(out)
}

func (a *analyzer) analyzeJob(wf *workflow, j *job, ctx context) {
	steps := a.expandSteps(wf, j.Steps, 0, map[string]bool{})
	if ctx.CallerJob != nil {
		// A reusable workflow's inputs.* come from the calling job.
		for i := range steps {
			steps[i].With = substInputs(steps[i].With, ctx.CallerJob.With)
			steps[i].Env = substInputs(steps[i].Env, ctx.CallerJob.With)
			steps[i].Run = substText(steps[i].Run, ctx.CallerJob.With)
		}
	}
	agents := findAgents(steps)
	if len(agents) == 0 {
		return
	}
	a.agents += len(agents)
	perms := effectivePerms(wf, j, ctx)

	gateSteps := map[string]bool{}
	gateBefore := make([]string, len(steps)+1)
	cur := ""
	for i := range steps {
		gateBefore[i] = cur
		s := &steps[i]
		// A step whose output comes from a permission check gates the
		// steps whose if: tests that output for a value the step writes
		// only when the check passed.
		if s.ID != "" {
			for _, c := range append([]string{j.If}, stepIfs(steps)...) {
				for _, m := range posOutTestRe.FindAllStringSubmatch(strings.ToLower(c), -1) {
					id, name, val := m[1]+m[4], m[2]+m[5], m[3]+m[6]
					if strings.EqualFold(id, s.ID) && posValRe.MatchString(val) && a.outputCredited(s, name, val) {
						gateSteps[id+"."+name+"="+val] = true
					}
				}
			}
		}
		// A failed check stops the later steps only when it fails the
		// step and the step doesn't carry on after a failure.
		if a.stepStops(s) {
			cur = fmt.Sprintf("permission check in step %q", s.label())
		}
	}

	// jobGate judges the job's checks for one event: its own if:, the
	// jobs it needs, and the calling job of a reusable workflow.
	jobGate := func(event string) (bool, string) {
		if ok, why := a.gateFor(j.If, gateSteps, event); ok {
			return true, why
		}
		if ok, why := a.neededGate(wf, j, map[string]bool{}, event); ok {
			return true, why
		}
		if ctx.CallerJob != nil && !runsRegardless(j.If) {
			if ok, why := a.gateFor(ctx.CallerJob.If, nil, event); ok {
				return true, why
			}
			return a.neededGate(ctx.CallerWF, ctx.CallerJob, map[string]bool{}, event)
		}
		return false, ""
	}
	// An if: on another job's outputs can't be judged here: whether
	// outsiders get through depends on what that job writes.
	dependsOn := ""
	for _, cond := range []string{j.If, callerIf(ctx)} {
		if m := needsOutputRe.FindStringSubmatch(cond); m != nil && dependsOn == "" {
			dependsOn = m[1]
		}
	}
	if ok, _ := jobGate(""); j.Environment != "" && !ok {
		a.notes = append(a.notes, fmt.Sprintf("%s:%d: job %q uses environment %q; if it requires reviewers, outsiders cannot start it alone", wf.Path, j.Line, j.ID, j.Environment))
	}

	var maintainerEvents, forkEvents []string
	for _, t := range ctx.Triggers {
		switch classify(t) {
		case startMaintainer:
			maintainerEvents = append(maintainerEvents, eventLabel(t))
		case startForkPR:
			forkEvents = append(forkEvents, eventLabel(t))
		}
	}

	var env func(string) []string
	left := 0
	for ai, ag := range agents {
		s := ag.Step
		loc := where{wf.Path, ag.Line, j.ID, s.label(), ag.Name, s.Via}
		if a.ignored(wf, j, s, "") {
			continue
		}
		add := func(f Finding) {
			if !a.ignored(wf, j, s, f.Rule) {
				a.add(f)
			}
		}
		builtin, opened := builtinGate(ag, ctx.Triggers)
		// gatedFor judges every check in front of this step for one event.
		gatedFor := func(event string) (bool, string) {
			if ok, why := jobGate(event); ok {
				return true, why
			}
			if ok, why := a.gateFor(s.If, gateSteps, event); ok {
				return true, why
			}
			// always(), failure() or cancelled() runs the step after a
			// failed check too.
			if gateBefore[ag.Index] != "" && !runsRegardless(s.If) {
				return true, gateBefore[ag.Index]
			}
			if builtin {
				return true, ag.Name + " only runs for users with write access"
			}
			return false, ""
		}
		// Outsiders can start it through any trigger they can cause and
		// no check stops; the rest reach it only through trusted users.
		var outsiderEvents, textEvents []string
		forkOpen := false
		gateWhy := ""
		for _, t := range ctx.Triggers {
			ok, why := gatedFor(t.Event)
			// Fork pull requests run with no secrets and a read-only token;
			// the self-hosted runner check covers the case where that is not enough.
			if untrustedTrigger(t) && t.Event != "pull_request" && !trustedRun(why) {
				textEvents = append(textEvents, eventLabel(t))
			}
			if classify(t) == startOutsider && !ok {
				outsiderEvents = append(outsiderEvents, eventLabel(t))
			}
			if classify(t) == startForkPR && !ok {
				forkOpen = true
			}
			if ok && gateWhy == "" && untrustedTrigger(t) && !trustedRun(why) {
				gateWhy = why
			}
		}
		gate := len(outsiderEvents) == 0
		r := a.reachOf(wf, j, steps, ag, ctx, perms)
		if ai == 0 || agents[ai-1].Step != s {
			env, left = envOf(&ag, wf, j), maxStepExpand
		}
		inputs := make(map[string]value, len(ag.Inputs))
		for k, v := range ag.Inputs {
			inputs[k] = value{Text: expand(v.Text, env, &left), Line: v.Line}
		}
		unsafe := unsafeMode(ag.Family, inputs, expand(ag.Args, env, &left), env)
		inj := injections(ag, wf, j)

		outsider := len(outsiderEvents) > 0 && !gate && !ctx.Unknown
		textUntrusted := len(textEvents) > 0 && !ctx.Unknown

		// 1a. Outsiders may reach it, but only if another job's output
		// lets them; the scan can't tell what that job writes.
		reported := false
		if outsider && dependsOn != "" && (ag.Tools || r.sensitive()) && r.strong() {
			why := []string{
				"started by " + strings.Join(outsiderEvents, ", ") + ", which any GitHub user can cause on a public repository",
				fmt.Sprintf("whether it runs depends on what job %q outputs, which the scan cannot work out", dependsOn),
			}
			why = appendUnsafe(why, unsafe, inj)
			un := append([]string{fmt.Sprintf("whether it runs depends on what job %q outputs", dependsOn)}, a.unresolvedFor(wf, j, s, ctx, ag)...)
			add(Finding{Rule: RuleOutsiderStart, Severity: Medium, where: loc, Title: fmt.Sprintf("Outsiders may reach %s, depending on what job %q outputs, and it can reach %s", ag.Name, dependsOn, short(r.list())), Why: why, Reaches: r.list(), Fix: "Check who triggered the run in the job that decides (an author_association or actor check in its if:), or in this job's own if:. " + keepKeysOff, Certainty: CertaintyUnclear, Unresolved: un, Kryptcode: r.Kryptcode})
			reported = true
		}
		// 1. Anyone can start an agent that holds secrets.
		if !reported && outsider {
			sev := Low
			title := fmt.Sprintf("Anyone can start %s here", ag.Name)
			switch {
			case r.strong() && ag.Tools:
				sev = High
				title = fmt.Sprintf("Anyone can start %s, and it can reach %s", ag.Name, short(r.list()))
				if len(unsafe) > 0 || len(inj) > 0 {
					sev = Critical
				}
			case r.sensitive():
				sev = Medium
				title = fmt.Sprintf("Anyone can start %s, and it can reach %s", ag.Name, short(r.list()))
			}
			why := []string{"started by " + strings.Join(outsiderEvents, ", ") + ", which any GitHub user can cause on a public repository"}
			if opened != "" {
				why = append(why, opened)
			} else {
				why = append(why, "nothing checks who triggered it (no author_association or actor check in if:)")
			}
			if !ag.Tools {
				why = append(why, "it only calls a model and has no tools, so it cannot read secrets; an outsider can use up your model quota and shape its answer")
			}
			why = appendUnsafe(why, unsafe, inj)
			f := Finding{Rule: RuleOutsiderStart, Severity: sev, where: loc, Title: title, Why: why, Reaches: r.list(), Fix: fixOutsider(ag, opened != "", outsiderEvents), Kryptcode: r.Kryptcode}
			un := a.unresolvedFor(wf, j, s, ctx, ag)
			if dependsOn != "" {
				un = append([]string{fmt.Sprintf("whether it runs depends on what job %q outputs", dependsOn)}, un...)
			}
			if len(un) > 0 {
				f.Certainty, f.Unresolved = CertaintyUnclear, un
			}
			add(f)
			reported = true
		}
		// 2. Gated, but the agent reads text an outsider wrote.
		if !reported && textUntrusted && ag.Tools && r.strong() && !authorOnlyText(gateWhy, ctx.Triggers) {
			sev := Medium
			if len(unsafe) > 0 {
				sev = High
			}
			starter := gateWhy
			if starter == "" && len(maintainerEvents) > 0 {
				starter = "only maintainers can cause " + strings.Join(maintainerEvents, ", ")
			}
			why := []string{
				"runs on " + strings.Join(textEvents, ", ") + ", so it reads issue, pull request or comment text that anyone can write",
			}
			if starter != "" {
				why = append(why, "that limits who can start it ("+starter+"), not who wrote the text it reads")
			}
			why = appendUnsafe(why, unsafe, nil)
			add(Finding{Rule: RuleOutsiderText, Severity: sev, where: loc, Title: fmt.Sprintf("%s reads text from outsiders and can reach %s", ag.Name, short(r.list())), Why: why, Reaches: r.list(), Fix: fixOutsiderText(), Kryptcode: r.Kryptcode})
			reported = true
		}
		// 3. Outsider text pasted into the prompt. With no tools, it only
		// matters where the run holds the project's secrets or quota.
		if len(inj) > 0 && (ag.Tools || textUntrusted) {
			sev := Low
			switch {
			case !ag.Tools:
				// The text can only change the model's answer.
			case outsider:
				sev = High
			case textUntrusted:
				sev = Medium
			}
			add(Finding{
				Rule: RuleEventTextInPrompt, Severity: sev, where: loc, Title: fmt.Sprintf("Text that others write goes straight into the %s prompt", ag.Name),
				Why: []string{"the prompt includes " + strings.Join(inj, ", ")}, Fix: fixInjection(),
			})
		}
		// 4. Unrestricted mode with nothing above to make it urgent.
		if len(unsafe) > 0 && !reported {
			add(Finding{
				Rule: RuleUnrestricted, Severity: Info, where: loc, Title: fmt.Sprintf("%s runs with no limits on what it can do", ag.Name),
				Why: []string{strings.Join(unsafe, "; ")}, Fix: "Only allow the commands and tools the job needs. This matters most if the workflow ever runs on issues, comments or pull requests from others.",
			})
		}
		// 5. Agent output run as shell code.
		if s.ID != "" {
			for k := ag.Index + 1; k < len(steps); k++ {
				ns := &steps[k]
				if ns.Run == "" {
					continue
				}
				ref := "steps." + s.ID + ".outputs"
				direct := false
				for _, e := range exprRe.FindAllString(ns.Run, -1) {
					if strings.Contains(strings.ReplaceAll(e, " ", ""), ref) {
						direct = true
					}
				}
				viaEnv := false
				for name, v := range byName(ns.Env) {
					if strings.Contains(strings.ReplaceAll(v.Text, " ", ""), ref) && evalRe.MatchString(ns.Run) && strings.Contains(ns.Run, name) {
						viaEnv = true
					}
				}
				if direct || viaEnv {
					sev := Medium
					if textUntrusted || outsider {
						sev = High
					}
					how := "the script includes ${{ " + ref + ".* }}, so the agent's words become shell code"
					if !direct {
						how = "the script runs the agent's output (eval, sh -c or source)"
					}
					add(Finding{
						Rule: RuleOutputInShell, Severity: sev, where: where2(wf, j, ns, ns.RunLine), Title: fmt.Sprintf("Output from %s is run as shell code", ag.Name),
						Why: []string{how}, Fix: "Pass the output through an env variable and treat it as data: quote it, never eval it, and check it against what you expect.",
					})
				}
			}
		}
		// 6. Verbose logs on public runs.
		if ag.Action != nil {
			var verbose []string
			for _, k := range []string{"show_full_output", "gemini_debug"} {
				if strings.EqualFold(strings.TrimSpace(ag.Inputs[k].Text), "true") {
					verbose = append(verbose, k+": true")
				}
			}
			if len(verbose) > 0 && textUntrusted {
				sev := Medium
				if outsider {
					sev = High
				}
				add(Finding{
					Rule: RuleLogLeak, Severity: sev, where: loc, Title: fmt.Sprintf("%s writes everything it reads to the public run log", ag.Name),
					Why: []string{strings.Join(verbose, ", ") + " puts file contents and tool output in the log, which anyone can read on a public repository"}, Fix: "Remove " + strings.Join(verbose, " and ") + " from workflows that handle issues, comments or pull requests.",
				})
			}
		}
		// 7. Cloud or SSH credentials written to disk before the agent runs.
		if len(r.CredFiles) > 0 && textUntrusted && ag.Tools {
			sev := Medium
			if outsider {
				sev = High
			}
			add(Finding{
				Rule: RuleCredFiles, Severity: sev, where: loc, Title: fmt.Sprintf("%s runs after credentials were saved on the runner", ag.Name),
				Why: append([]string{"an earlier step in the same job left credentials on disk, and the agent can read files"}, r.CredFiles...),
				Fix: "Move the login step to a separate job, or run it after the agent. If the agent needs the cloud, give it a short-lived, narrow role.",
			})
		}
		// 8. A second agent pass in the same workspace.
		if ag.Writable && textUntrusted && ai+1 < len(agents) && agents[ai+1].Step != ag.Step {
			nx := agents[ai+1]
			add(Finding{
				Rule: RuleSharedWorkspace, Severity: Medium, where: loc, Title: "A later agent run in this job uses files the first one could change",
				Why: []string{fmt.Sprintf("%s can write files, and %q at line %d runs next in the same checkout, loading AGENTS.md, CLAUDE.md and settings the first run may have changed", ag.Name, nx.Step.label(), nx.Line)},
				Fix: "Run each agent pass in its own job with a fresh checkout, or make the earlier pass read-only.",
			})
		}
		// 9. Agent runs in a checkout of the pull request's own code.
		if prHeadCheckout(steps[:ag.Index]) && hasEvent(ctx.Triggers, "pull_request_target", "workflow_run", "issue_comment", "pull_request_review_comment", "pull_request_review") && ag.Tools {
			sev := Medium
			if r.sensitive() && (!gate || hasEvent(ctx.Triggers, "issue_comment", "pull_request_review_comment", "pull_request_review", "workflow_run") || len(maintainerEvents) > 0) {
				// With a check on the author, only a maintainer reopening
				// someone else's pull request runs outside code.
				sev = High
			}
			add(Finding{
				Rule: RulePRCode, Severity: sev, where: loc, Title: fmt.Sprintf("%s runs inside the pull request's own code", ag.Name),
				Why:     []string{"an earlier step checks out the pull request head in a run that has secrets, so CLAUDE.md, AGENTS.md, .mcp.json, .claude/settings.json and .env come from the contributor"},
				Reaches: r.list(), Fix: "Check out the base branch for the agent and read the change as a diff, or run the agent on pull_request with no secrets.",
			})
		}
		// 10. A long-lived token handed to the agent.
		for _, m := range []map[string]value{ag.Inputs, ag.Step.Env} {
			for k, v := range byName(m) {
				if !tokenKeyRe.MatchString(k) {
					continue
				}
				if names, _ := secretNames(v.Text); len(names) > 0 {
					sev := Low
					if textUntrusted || outsider {
						sev = Medium
					}
					add(Finding{
						Rule: RuleLongLivedToken, Severity: sev, where: loc, Title: fmt.Sprintf("%s gets a long-lived token (%s)", ag.Name, names[0]),
						Why: []string{fmt.Sprintf("%s: secret %s is not the per-run GITHUB_TOKEN; if it leaks it keeps working until someone revokes it", k, names[0])},
						Fix: "Use the per-run GITHUB_TOKEN or a GitHub App token minted for this run, scoped to this repository.",
					})
				}
			}
		}
		// 11. Fork pull requests start an agent on a self-hosted runner.
		if len(forkEvents) > 0 && forkOpen && j.SelfHosted && ag.Tools {
			sev := Medium
			if len(unsafe) > 0 {
				sev = High
			}
			add(Finding{
				Rule: RuleSelfHosted, Severity: sev, where: loc, Title: fmt.Sprintf("Pull requests from forks start %s on your own runner", ag.Name),
				Why: []string{"pull_request runs from forks have no secrets, but a self-hosted runner keeps files, caches and network access between runs", "runs-on: " + j.RunsOn},
				Fix: "Use a GitHub-hosted runner for fork pull requests, or require approval for outside contributors' runs.",
			})
		}
	}
}

// authorOnlyText is true when the check is on the user who triggered the
// run and, for every trigger, that user also wrote the text the run is
// about: a new issue, discussion or pull request, or an edit to it. Label
// gates are excluded: there a maintainer acts on an outsider's text.
func authorOnlyText(gateWhy string, ts []trigger) bool {
	if gateWhy == "" || strings.HasPrefix(gateWhy, "needs a label") {
		return false
	}
	authorTypes := map[string]bool{"opened": true, "edited": true, "reopened": true, "synchronize": true, "created": true}
	for _, t := range ts {
		switch t.Event {
		case "issues", "discussion":
			if len(t.Types) == 0 {
				return false // the defaults include labeled and assigned
			}
		case "pull_request_target":
			if len(t.Types) == 0 {
				continue // opened, synchronize, reopened
			}
		default:
			if untrustedText(t.Event) {
				return false
			}
			continue
		}
		for _, ty := range t.Types {
			if !authorTypes[ty] {
				return false
			}
		}
	}
	return true
}

var needsOutputRe = regexp.MustCompile(`needs\s*\.\s*([\w-]+)\s*\.\s*outputs`)

func callerIf(ctx context) string {
	if ctx.CallerJob == nil {
		return ""
	}
	return ctx.CallerJob.If
}

// coeKind is what continue-on-error says about a failed step or job.
type coeKind int

const (
	coeNo    coeKind = iota // not set or false: a failure stops it
	coeYes                  // true: it carries on after a failure
	coeMaybe                // set at run time
)

func coeOf(v string) coeKind {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "false":
		return coeNo
	case "true":
		return coeYes
	}
	return coeMaybe
}

var (
	// exitStopRe is an exit with a status that may be non-zero: a number
	// other than 0 or a variable.
	exitStopRe  = regexp.MustCompile(`\bexit[ \t]+([1-9]\d*|\$\{?[A-Za-z_?]\w*\}?)`)
	grepQRe     = regexp.MustCompile(`\bgrep\s+-\w*q`)
	setPlusERe  = regexp.MustCompile(`(?m)(^|[;&\s])set\s+(\+e\b|\+o\s+errexit)`)
	shHeredocRe = regexp.MustCompile(`<<-?[ \t]*(['"]?)([A-Za-z_]\w*)(['"]?)`)
	funcDefRe   = regexp.MustCompile(`(?m)^[ \t]*(?:function[ \t]+)?([A-Za-z_][\w-]*)[ \t]*(?:\([ \t]*\))?[ \t]*\{`)
	bareVarRe   = regexp.MustCompile(`^\$\{?[A-Za-z_?]\w*\}?$`)
	// condStartRe starts a command whose failure doesn't stop bash -e.
	condStartRe = regexp.MustCompile(`^(if|elif|while|until|!)(\s|$)`)
	keywordRe   = regexp.MustCompile(`^(then|do|else)\s+`)
	testCmdRe   = regexp.MustCompile(`^(\[\[?|test)\s`)
)

// shellView is the shell text with what never runs as a command taken
// out: heredoc bodies, bodies of functions that are never called, and the
// text inside quotes ("$var" alone is kept as $var).
func shellView(run string) string { return shellViewMode(run, false) }

// shellViewKeep is shellView with the text inside quotes kept, so that
// what a step writes to GITHUB_OUTPUT can be read.
func shellViewKeep(run string) string { return shellViewMode(run, true) }

func shellViewMode(run string, keep bool) string {
	var kept []string
	lines := strings.Split(run, "\n")
	for i := 0; i < len(lines); i++ {
		kept = append(kept, lines[i])
		if m := shHeredocRe.FindStringSubmatch(lines[i]); m != nil {
			for i+1 < len(lines) && strings.TrimSpace(lines[i+1]) != m[2] {
				i++
			}
			i++ // the closing word
		}
	}
	t := strings.Join(kept, "\n")
	var b strings.Builder
	for i := 0; i < len(t); i++ {
		c := t[i]
		switch c {
		case '\\':
			b.WriteByte(c)
			if i+1 < len(t) {
				i++
				b.WriteByte(t[i])
			}
		case '\'':
			j := strings.IndexByte(t[i+1:], '\'')
			if j < 0 {
				return b.String()
			}
			if keep {
				b.WriteString(t[i+1 : i+1+j])
			} else {
				b.WriteString("''")
			}
			i += j + 1
		case '"':
			j := i + 1
			for j < len(t) && t[j] != '"' {
				if t[j] == '\\' {
					j++
				}
				j++
			}
			if j > len(t) {
				j = len(t)
			}
			// Kept: "$var" alone, a command with the permission lookup in
			// it ("$(gh api .../permission)"), or everything in keep mode.
			if keep || bareVarRe.MatchString(t[i+1:j]) || permAPIRe.MatchString(t[i+1:j]) {
				b.WriteString(t[i+1 : j])
			} else {
				b.WriteString(`""`)
			}
			i = j
		default:
			b.WriteByte(c)
		}
	}
	t = b.String()
	// Functions that are never called, blanked out last to first so the
	// offsets stay right.
	defs := funcDefRe.FindAllStringSubmatchIndex(t, -1)
	for k := len(defs) - 1; k >= 0; k-- {
		m := defs[k]
		name := t[m[2]:m[3]]
		depth, end := 0, len(t)
		for i := m[1] - 1; i < len(t); i++ {
			if t[i] == '{' {
				depth++
			} else if t[i] == '}' {
				depth--
				if depth == 0 {
					end = i + 1
					break
				}
			}
		}
		rest := t[:m[0]] + t[end:]
		if !regexp.MustCompile(`(^|[\s;&|(])` + regexp.QuoteMeta(name) + `($|[\s;&|)])`).MatchString(rest) {
			t = t[:m[0]] + strings.Repeat(" ", end-m[0]) + t[end:]
		}
	}
	return t
}

var swallowRe = regexp.MustCompile(`\|\|\s*(true|:|exit\s+0)\s*$`)

// knownNoStop reports whether a step plainly carries on when its check
// fails: it is marked continue-on-error: true, or its shell has no exit
// that can stop it and every grep -q or test in it either runs after
// set +e or ends in || true, || : or || exit 0.
func knownNoStop(s *step) bool {
	if coeOf(s.ContinueOnError) == coeYes {
		return true
	}
	run := stripShellComments(s.Run)
	if run == "" || permStops(run) {
		return false
	}
	v := shellView(run)
	if exitStopRe.MatchString(v) {
		return false
	}
	if setPlusERe.MatchString(v) {
		return true
	}
	checks := 0
	for _, line := range strings.Split(v, "\n") {
		for _, cmd := range strings.Split(line, ";") {
			cmd = keywordRe.ReplaceAllString(strings.TrimSpace(cmd), "")
			if !grepQRe.MatchString(cmd) && !testCmdRe.MatchString(cmd) {
				continue
			}
			if condStartRe.MatchString(cmd) || !swallowRe.MatchString(cmd) {
				return false
			}
			checks++
		}
	}
	return checks > 0
}

var scriptOutputRe = regexp.MustCompile(`setOutput\s*\(|GITHUB_OUTPUT`)

// scriptText is the code a step runs in actions/github-script, and in
// repository scripts it starts, as far as the scan could read them.
func (a *analyzer) scriptText(s *step) []string {
	var code, files []string
	if matchRepo(s.Uses, "actions/github-script") {
		code = append(code, s.With["script"].Text)
		for _, m := range requireRe.FindAllStringSubmatch(s.With["script"].Text, -1) {
			files = append(files, m[1]+m[2])
		}
	}
	for _, m := range scriptFileRe.FindAllStringSubmatch(s.Run, -1) {
		files = append(files, m[1])
	}
	for _, f := range files {
		if b, err := a.readScript(s, f); err == nil {
			code = append(code, string(b))
		}
	}
	return code
}

// scriptStops reports whether a script the step runs looks up the user's
// permission and fails the step when the check fails: setFailed,
// process.exit with a non-zero status, or a throw no catch swallows.
func (a *analyzer) scriptStops(s *step) bool {
	if a.scriptChecks(s) != scriptYes {
		return false
	}
	for _, c := range a.scriptText(s) {
		if jsStops(c) {
			return true
		}
	}
	return false
}

// permOutput reports whether a step writes an output from a permission
// check: a permission action, the gh-aw membership check, a shell lookup
// that writes GITHUB_OUTPUT, or a gate script that sets an output.
func (a *analyzer) permOutput(s *step) bool {
	for _, g := range gateActions {
		if matchRepo(s.Uses, g) {
			return true
		}
	}
	if roles, ok := s.Env["GH_AW_REQUIRED_ROLES"]; ok && matchRepo(s.Uses, "actions/github-script") && !listHas(strings.ToLower(roles.Text), "all") && strings.TrimSpace(roles.Text) != "" && !strings.Contains(roles.Text, "${{") {
		return true
	}
	if run := stripShellComments(s.Run); run != "" && permAPIRe.MatchString(run) && strings.Contains(run, "GITHUB_OUTPUT") {
		return true
	}
	if a.scriptChecks(s) == scriptYes {
		for _, c := range a.scriptText(s) {
			if scriptPermRe.MatchString(c) && scriptOutputRe.MatchString(c) {
				return true
			}
		}
	}
	return false
}

// hasLookup reports whether a step looks up the user's permission at all.
func (a *analyzer) hasLookup(s *step) bool {
	if run := stripShellComments(s.Run); run != "" && permAPIRe.MatchString(run) {
		return true
	}
	if a.permOutput(s) {
		return true
	}
	for _, c := range a.scriptText(s) {
		if scriptPermRe.MatchString(c) {
			return true
		}
	}
	return false
}

var regardlessRe = regexp.MustCompile(`(?i)\b(always|failure|cancelled)\s*\(`)

// runsRegardless reports whether an if: lets a job run even when a job it
// needs was skipped or failed.
func runsRegardless(cond string) bool { return regardlessRe.MatchString(cond) }

var varsRe = regexp.MustCompile(`(?i)\bvars\s*\.\s*([A-Za-z0-9_]+)`)

// unresolved lists what in front of job j the files can't settle: an
// environment that may require reviewers, a repository variable, a test
// on the repository's name when the name isn't known, or a gate job that
// runs a script the scan couldn't read.
func (a *analyzer) unresolved(wf *workflow, j *job, s *step, ctx context) []string {
	var out []string
	conds := []string{j.If, s.If, callerIf(ctx)}
	jobs := []*job{j}
	if ctx.CallerJob != nil {
		jobs = append(jobs, ctx.CallerJob)
	}
	// Needed jobs whose skip also skips this one.
	seen := map[string]bool{}
	var walk func(w *workflow, jj *job, depth int)
	walk = func(w *workflow, jj *job, depth int) {
		if w == nil || depth > 8 {
			return
		}
		for n := range byName(requiredNeeds(jj)) {
			if seen[n] {
				continue
			}
			seen[n] = true
			for _, d := range w.Jobs {
				if d.ID == n {
					conds = append(conds, d.If)
					jobs = append(jobs, d)
					walk(w, d, depth+1)
				}
			}
		}
	}
	walk(wf, j, 0)
	if ctx.CallerJob != nil {
		walk(ctx.CallerWF, ctx.CallerJob, 0)
	}
	for _, jj := range jobs {
		if jj.Environment != "" {
			out = append(out, fmt.Sprintf("job %q uses environment %q; if that environment requires reviewers, outsiders can't start it alone, and its settings aren't in the files", jj.ID, jj.Environment))
		}
	}
	for _, c := range conds {
		for _, m := range varsRe.FindAllStringSubmatch(c, -1) {
			out = append(out, fmt.Sprintf("it runs only when repository variable %s allows it, and its value isn't in the files", m[1]))
		}
		if a.repo == "" {
			for _, t := range splitAll(c) {
				if m := repoEqRe.FindStringSubmatch(strings.ToLower(t)); m != nil {
					out = append(out, fmt.Sprintf("it runs only in %s, and the scan wasn't told this repository's name", m[1]+m[2]))
				}
			}
		}
	}
	for _, jj := range jobs[1:] {
		for i := range jj.Steps {
			switch a.scriptChecks(&jj.Steps[i]) {
			case scriptUnknown:
				out = append(out, fmt.Sprintf("job %q runs a script the scan couldn't read, and it may check who triggered the run", jj.ID))
			case scriptCatches:
				out = append(out, fmt.Sprintf("job %q looks up the user's permission in a script that catches errors and goes on, so whether a failed check stops anyone isn't clear from the files", jj.ID))
			}
		}
	}
	// A permission lookup in front of the agent that the scan didn't
	// credit as a gate: the finding stands, but someone should look.
	for k, jj := range jobs {
		said := false
		for i := range jj.Steps {
			st := &jj.Steps[i]
			if k == 0 && (s == nil || st.Line >= s.Line) {
				break // only steps before the agent step in its own job
			}
			if !a.hasLookup(st) {
				continue
			}
			if k == 0 && s != nil && runsRegardless(s.If) {
				break // the agent step runs whatever the check found
			}
			run := stripShellComments(st.Run)
			stops := (run != "" && permStops(run)) || a.scriptStops(st)
			switch {
			case stops && coeOf(st.ContinueOnError) == coeMaybe:
				out = append(out, fmt.Sprintf("job %q has a permission check whose continue-on-error is set at run time, so whether a failed check stops the job isn't in the files", jj.ID))
			case stops && k > 0 && coeOf(jj.ContinueOnError) != coeNo:
				out = append(out, fmt.Sprintf("job %q has a permission check, but the job is marked continue-on-error, so whether the jobs after it still run when the check fails isn't certain", jj.ID))
			case stops, knownNoStop(st):
				// A stop the needs or the step's own if: get past, or a
				// check that plainly never stops: the finding is sure.
				continue
			case a.scriptChecks(st) == scriptCatches || a.scriptChecks(st) == scriptUnknown:
				continue // said above
			case !said:
				out = append(out, fmt.Sprintf("job %q looks up the user's permission, but not in a form the scan can confirm stops outsiders (an exit with a non-zero status, a failing check under bash -e, setFailed, or an output the condition reads)", jj.ID))
			}
			said = true
		}
	}
	return uniq(out)
}

// unresolvedFor adds what about the agent step itself the files can't
// settle.
func (a *analyzer) unresolvedFor(wf *workflow, j *job, s *step, ctx context, ag agentStep) []string {
	out := a.unresolved(wf, j, s, ctx)
	if ctx.Dispatched != "" {
		out = append(out, "it is started by a dispatch from "+ctx.Dispatched+", which outsiders can trigger; whether that dispatch is sent, and with what inputs, is decided at run time")
	}
	if ag.CLI != nil && ag.CLI.OtherUser {
		out = append(out, "the agent runs as another user; whether that user can still read the job's secrets (through sudo, the parent process or the runner's files) isn't in the files")
	}
	return out
}

// splitAll breaks a condition into its && and || terms.
func splitAll(cond string) []string {
	c := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(cond), "${{"), "}}")
	var out []string
	for _, o := range splitTop(stripParens(c), "||") {
		for _, a := range splitTop(stripParens(o), "&&") {
			out = append(out, stripParens(a))
		}
	}
	return out
}

// resultTestRe finds tests on a needed job's result.
var resultTestRe = regexp.MustCompile(`(?i)needs\s*\.\s*([\w-]+)\s*\.\s*result\s*(==|!=)\s*'(\w+)'`)

// tie says how a job depends on a needed job: it runs only if the needed
// job passed, only if it wasn't skipped (so it still runs when the needed
// job failed), or only if it didn't fail (!failure(): it still runs when
// the needed job was skipped).
type tie int

const (
	tiePassed tie = iota + 1
	tieNotSkipped
	tieNotFailed
)

// notFailureRe finds !failure() in an if:.
var notFailureRe = regexp.MustCompile(`!\s*failure\s*\(\s*\)`)

// requiredNeeds lists the needed jobs that j can't run without. With no
// always(), failure() or cancelled(), a needed job that fails or is
// skipped skips j. With one of those, only a result test on every ||
// branch ties j: == 'success', or != 'failure' and != 'skipped' together,
// tie it fully; != 'skipped' alone ties it only to a skip.
func requiredNeeds(j *job) map[string]tie {
	out := map[string]tie{}
	if !runsRegardless(j.If) {
		for _, n := range j.Needs {
			out[n] = tiePassed
		}
		return out
	}
	first := true
	for _, br := range splitTop(stripParens(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(j.If), "${{"), "}}")), "||") {
		cur := map[string]tie{}
		notSkipped, notFailed := map[string]bool{}, map[string]bool{}
		for _, m := range resultTestRe.FindAllStringSubmatch(br, -1) {
			name, op, val := m[1], m[2], strings.ToLower(m[3])
			switch {
			case op == "==" && val == "success":
				cur[name] = tiePassed
			case op == "!=" && val == "skipped":
				notSkipped[name] = true
			case op == "!=" && val == "failure":
				notFailed[name] = true
			}
		}
		// !failure() in the branch: any needed job that fails skips j.
		if notFailureRe.MatchString(br) {
			for _, n := range j.Needs {
				notFailed[n] = true
			}
		}
		for n := range notSkipped {
			if cur[n] == 0 {
				if notFailed[n] {
					cur[n] = tiePassed
				} else {
					cur[n] = tieNotSkipped
				}
			}
		}
		for n := range notFailed {
			if cur[n] == 0 {
				cur[n] = tieNotFailed
			}
		}
		if first {
			out, first = cur, false
			continue
		}
		for n, t := range out {
			c, ok := cur[n]
			switch {
			case !ok:
				delete(out, n)
			case c == t:
			case t == tiePassed:
				out[n] = c // the weaker tie wins
			case c == tiePassed:
			default:
				delete(out, n) // one branch runs on a skip, the other on a failure
			}
		}
	}
	return out
}

// neededGate looks for a check on who triggered the run in the jobs j
// needs, directly or through their own needs. A skipped needed job skips
// j too, unless j's if: uses always(), failure() or cancelled() without
// also testing that job's result.
func (a *analyzer) neededGate(wf *workflow, j *job, seen map[string]bool, event string) (bool, string) {
	if wf == nil {
		return false, ""
	}
	for n, t := range byName(requiredNeeds(j)) {
		if seen[n] {
			continue
		}
		seen[n] = true
		for _, dep := range wf.Jobs {
			if dep.ID != n {
				continue
			}
			// A gate in dep's own if: skips it, which ties of both kinds
			// follow. A step that stops dep by failing only holds when j
			// needs dep to pass.
			skipHolds := t == tiePassed || t == tieNotSkipped
			if ok, why := a.gateFor(dep.If, nil, event); ok && skipHolds {
				return true, why + " in job " + strconv.Quote(dep.ID)
			}
			if (t == tiePassed || t == tieNotFailed) && a.jobStops(dep) {
				return true, "permission check in job " + strconv.Quote(dep.ID)
			}
			if a.outputGate(dep, j.If) {
				return true, "permission check in job " + strconv.Quote(dep.ID)
			}
			// dep is skipped when what it needs fails or is skipped.
			if ok, why := a.neededGate(wf, dep, seen, event); ok && skipHolds {
				return true, why
			}
		}
	}
	return false, ""
}

var (
	// scriptPermRe finds a permission lookup in JavaScript or Python.
	scriptPermRe = regexp.MustCompile(`\b(getCollaboratorPermissionLevel|checkCollaborator|getMembershipForUserInOrg|checkMembershipForUser|getMembershipForUser)\s*\(|(request|fetch|get|api|gh\s+api)\b[^\n]*collaborators/[^\s'"]+/permission`)
	// scriptStopRe is how a gate script acts on what it found.
	scriptStopRe   = regexp.MustCompile(`setFailed\s*\(|process\.exit\s*\(|setOutput\s*\(|sys\.exit\s*\(|\bexit\s+[1-9]|GITHUB_OUTPUT|throw\b|raise\b`)
	lineCommentRe  = regexp.MustCompile(`(?m)^\s*(//|#).*$|\s//[^'"\n]*$`)
	blockCommentRe = regexp.MustCompile(`(?s)/\*.*?\*/`)
	// scriptFileRe finds a repository script run by a step.
	scriptFileRe = regexp.MustCompile(`(?:^|\s)(?:node|python3?|bash|sh|tsx|ts-node|deno run|bun)\s+(?:[\w-]+\s+)*?\.?/?((?:\.github|scripts|tools)/[\w./-]+\.(?:js|mjs|cjs|ts|py|sh))`)
	requireRe    = regexp.MustCompile(`require\(\s*['"]\$\{\{\s*github\.workspace\s*\}\}/([^'"]+)['"]\s*\)|require\(\s*['"]\./([^'"]+)['"]\s*\)`)
)

// stepStops reports whether a step fails when its permission check
// fails: a shell or script form that stops, without continue-on-error.
func (a *analyzer) stepStops(s *step) bool {
	if coeOf(s.ContinueOnError) != coeNo {
		return false
	}
	if run := stripShellComments(s.Run); run != "" && permStops(run) {
		return true
	}
	return a.scriptStops(s)
}

// jobStops reports whether a job fails when a permission check in it
// fails, so a job that needs it to pass doesn't run.
func (a *analyzer) jobStops(j *job) bool {
	if coeOf(j.ContinueOnError) != coeNo {
		return false
	}
	for i := range j.Steps {
		if a.stepStops(&j.Steps[i]) {
			return true
		}
	}
	return false
}

// stepIfs lists the if: of each step.
func stepIfs(steps []step) []string {
	var out []string
	for i := range steps {
		out = append(out, steps[i].If)
	}
	return out
}

// posOutTestRe is a test that a step output equals a value, either way
// round.
var posOutTestRe = regexp.MustCompile(`steps\.([\w-]+)\.outputs\.([\w-]+)\s*==\s*'([^']*)'|'([^']*)'\s*==\s*steps\.([\w-]+)\.outputs\.([\w-]+)`)

// outputCredited reports whether step s writes output name as val only
// when its permission check passed, and runs whenever the job does.
func (a *analyzer) outputCredited(s *step, name, val string) bool {
	if strings.TrimSpace(s.If) != "" {
		return false // the lookup may be skipped, leaving the output empty
	}
	for _, g := range gateActions {
		if matchRepo(s.Uses, g) {
			return val == "true"
		}
	}
	if roles, ok := s.Env["GH_AW_REQUIRED_ROLES"]; ok && matchRepo(s.Uses, "actions/github-script") && !listHas(strings.ToLower(roles.Text), "all") && strings.TrimSpace(roles.Text) != "" && !strings.Contains(roles.Text, "${{") {
		return val == "true"
	}
	if run := stripShellComments(s.Run); run != "" && shellWritesOnPass(run, name, val) {
		return true
	}
	if a.scriptChecks(s) == scriptYes {
		for _, c := range a.scriptText(s) {
			if jsWritesOnPass(c, name, val) {
				return true
			}
		}
	}
	return false
}

// outputGate reports whether cond tests an output of dep for a value
// that a step of dep writes only when its permission check passed.
func (a *analyzer) outputGate(dep *job, cond string) bool {
	for _, m := range needsPosTestRe.FindAllStringSubmatch(strings.ToLower(cond), -1) {
		depID, name, val := m[1]+m[4], m[2]+m[5], m[3]+m[6]
		if !strings.EqualFold(depID, dep.ID) || !posValRe.MatchString(val) {
			continue
		}
		var out value
		for k, v := range byName(dep.Outputs) {
			if strings.EqualFold(k, name) {
				out = v
			}
		}
		expr := strings.ToLower(strings.TrimSpace(out.Text))
		expr = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(expr, "${{"), "}}"))
		// The job output passes a step output through, or is a positive
		// test of one (then it reads 'true').
		if sm := stepsOutOnlyRe.FindStringSubmatch(expr); sm != nil {
			if st := stepByID(dep, sm[1]); st != nil && a.outputCredited(st, sm[2], val) {
				return true
			}
		}
		if val == "true" {
			if sm := posOutTestRe.FindStringSubmatch(expr); sm != nil && strings.TrimSpace(posOutTestRe.ReplaceAllString(expr, "")) == "" {
				id, n, v := sm[1]+sm[4], sm[2]+sm[5], sm[3]+sm[6]
				if st := stepByID(dep, id); st != nil && posValRe.MatchString(v) && a.outputCredited(st, n, v) {
					return true
				}
			}
		}
	}
	return false
}

var (
	needsPosTestRe = regexp.MustCompile(`needs\.([\w-]+)\.outputs\.([\w-]+)\s*==\s*'([^']*)'|'([^']*)'\s*==\s*needs\.([\w-]+)\.outputs\.([\w-]+)`)
	stepsOutOnlyRe = regexp.MustCompile(`^steps\.([\w-]+)\.outputs\.([\w-]+)$`)
)

func stepByID(j *job, id string) *step {
	for i := range j.Steps {
		if strings.EqualFold(j.Steps[i].ID, id) {
			return &j.Steps[i]
		}
	}
	return nil
}

var shellCommentRe = regexp.MustCompile(`(?m)(^|\s)#.*$`)

// stripShellComments drops # comments so that a link or a note in one
// doesn't read as a check.
func stripShellComments(run string) string {
	return strings.TrimSpace(shellCommentRe.ReplaceAllString(run, "$1"))
}

// permCode reports whether code, comments aside, calls a permission
// lookup and acts on a result (fails, exits or writes an output).
func permCode(code string) bool {
	c := blockCommentRe.ReplaceAllString(code, "")
	c = lineCommentRe.ReplaceAllString(c, "")
	return scriptPermRe.MatchString(c) && scriptStopRe.MatchString(c)
}

type scriptVerdict int

const (
	scriptNone    scriptVerdict = iota // no script
	scriptYes                          // the script looks up the user's permission
	scriptNo                           // a script we read, with no such lookup
	scriptUnknown                      // a script we could not read
	scriptCatches                      // a lookup whose error a catch swallows
)

// scriptChecks reads the code a step runs (inline github-script or a
// repository file) and looks for a permission lookup.
func (a *analyzer) scriptChecks(s *step) scriptVerdict {
	var code []string
	var files []string
	if matchRepo(s.Uses, "actions/github-script") {
		code = append(code, s.With["script"].Text)
		for _, m := range requireRe.FindAllStringSubmatch(s.With["script"].Text, -1) {
			files = append(files, m[1]+m[2])
		}
	}
	for _, m := range scriptFileRe.FindAllStringSubmatch(s.Run, -1) {
		files = append(files, m[1])
	}
	if len(code) == 0 && len(files) == 0 {
		return scriptNone
	}
	caught := false
	for _, c := range code {
		if permCode(c) {
			if catchSwallows(c) {
				caught = true
				continue
			}
			return scriptYes
		}
	}
	unknown := false
	for _, f := range files {
		b, err := a.readScript(s, f)
		if err != nil {
			unknown = true
			continue
		}
		if permCode(string(b)) {
			if catchSwallows(string(b)) {
				caught = true
				continue
			}
			return scriptYes
		}
	}
	if unknown {
		return scriptUnknown
	}
	if caught {
		return scriptCatches
	}
	return scriptNo
}

var (
	jsCatchRe  = regexp.MustCompile(`\bcatch\s*(\([^)]*\))?\s*\{|\.catch\s*\(`)
	pyExceptRe = regexp.MustCompile(`(?m)^([ \t]*)except\b[^\n]*:[ \t]*\n`)
)

// catchSwallows reports whether a gate script catches an error and goes
// on without failing, writing an output or rethrowing, so a failed lookup
// may not stop the job.
func catchSwallows(code string) bool {
	c := blockCommentRe.ReplaceAllString(code, "")
	c = lineCommentRe.ReplaceAllString(c, "")
	for _, loc := range jsCatchRe.FindAllStringIndex(c, -1) {
		opening, closing := byte('{'), byte('}')
		if c[loc[1]-1] == '(' {
			opening, closing = '(', ')'
		}
		depth, end := 1, len(c)
		for i := loc[1]; i < len(c); i++ {
			if c[i] == opening {
				depth++
			} else if c[i] == closing {
				depth--
				if depth == 0 {
					end = i
					break
				}
			}
		}
		if !scriptStopRe.MatchString(c[loc[1]:end]) {
			return true
		}
	}
	for _, m := range pyExceptRe.FindAllStringSubmatchIndex(c, -1) {
		indent := c[m[2]:m[3]]
		var body []string
		for _, line := range strings.Split(c[m[1]:], "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			if !strings.HasPrefix(line, indent+" ") && !strings.HasPrefix(line, indent+"\t") {
				break
			}
			body = append(body, line)
		}
		if !scriptStopRe.MatchString(strings.Join(body, "\n")) {
			return true
		}
	}
	return false
}

func hasEvent(ts []trigger, events ...string) bool {
	for _, t := range ts {
		for _, e := range events {
			if t.Event == e {
				return true
			}
		}
	}
	return false
}

func prHeadCheckout(steps []step) bool {
	for i := range steps {
		s := &steps[i]
		if matchRepo(s.Uses, "actions/checkout") {
			if headRefExprRe.MatchString(s.With["ref"].Text) || headRefExprRe.MatchString(s.With["repository"].Text) {
				return true
			}
		}
		if s.Run != "" && prCheckoutRe.MatchString(s.Run) {
			return true
		}
	}
	return false
}

func eventLabel(t trigger) string {
	if t.DispatchedBy != "" {
		return "a " + t.Event + " sent by " + t.DispatchedBy
	}
	if len(t.Types) == 0 {
		return t.Event
	}
	return t.Event + " (" + strings.Join(t.Types, ", ") + ")"
}

func short(items []string) string {
	if len(items) == 0 {
		return "nothing sensitive"
	}
	first := items[0]
	if i := strings.Index(first, " ("); i > 0 {
		first = first[:i]
	}
	if len(items) == 1 {
		return first
	}
	return fmt.Sprintf("%s and %d more", first, len(items)-1)
}

func appendUnsafe(why, unsafe, inj []string) []string {
	if len(unsafe) > 0 {
		why = append(why, "no limits on what it runs: "+strings.Join(unsafe, "; "))
	}
	if len(inj) > 0 {
		why = append(why, "outsider text is pasted into its prompt: "+strings.Join(inj, ", "))
	}
	return why
}

type where struct {
	Path  string
	Line  int
	Job   string
	Step  string
	Agent string
	Via   string
}

func where2(wf *workflow, j *job, s *step, line int) where {
	if line == 0 {
		line = s.Line
	}
	return where{wf.Path, line, j.ID, s.label(), "", s.Via}
}

// ignored reports whether a "# kryptcode: ignore" comment covers the step
// (on its first line or the line above), the job, or the whole file.
func (a *analyzer) ignored(wf *workflow, j *job, s *step, rule string) bool {
	check := func(line int) bool {
		for _, l := range []int{line, line - 1} {
			if l >= 1 && l <= len(wf.Lines) && ignoreMatches(wf.Lines[l-1], rule) {
				return true
			}
		}
		return false
	}
	if s != nil && check(s.Line) {
		return true
	}
	if j != nil && check(j.Line) {
		return true
	}
	for _, l := range wf.Lines {
		if strings.Contains(l, "kryptcode: ignore-file") {
			return true
		}
	}
	return false
}

var ignoreRe = regexp.MustCompile(`#\s*kryptcode:\s*ignore(\[([^\]]*)\])?`)

func ignoreMatches(line, rule string) bool {
	m := ignoreRe.FindStringSubmatch(line)
	if m == nil {
		return false
	}
	if m[2] == "" {
		return true
	}
	if rule == "" {
		return false // a rule list never hides every rule
	}
	for _, r := range strings.Split(m[2], ",") {
		if strings.TrimSpace(r) == rule {
			return true
		}
	}
	return false
}
