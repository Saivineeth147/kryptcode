// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Package scan finds GitHub Actions workflows where outsiders can steer an
// AI coding agent that holds secrets.
package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// maxFile is the largest workflow file read; GitHub's own limit is lower.
const maxFile = 2 << 20

// Result is the outcome of a scan.
type Result struct {
	Root      string    `json:"root"`
	Files     []string  `json:"files"`
	Agents    int       `json:"agent_steps"`
	Findings  []Finding `json:"findings"`
	Notes     []string  `json:"notes,omitempty"`
	Errors    []string  `json:"errors,omitempty"`
	Generated []string  `json:"skipped_generated,omitempty"`
	// Missing lists files that Memory was not given but that the rules
	// asked for: local actions, called workflows and scripts. A caller that
	// downloads files one by one can add them and scan again.
	Missing []string `json:"missing,omitempty"`
	// NotRead lists files that the rules follow but could not read. Notes
	// names them too.
	NotRead []Unread `json:"not_read,omitempty"`
}

// Unread is a file that a scanned file uses and that could not be read, so
// what an agent in it could do is not in the result.
type Unread struct {
	Path   string `json:"path"`
	UsedBy string `json:"used_by,omitempty"` // path:line
	Why    string `json:"why"`
}

// Incomplete lists what could not be read: scanned files, and files that they
// use.
func (r *Result) Incomplete() []string {
	var out []string
	out = append(out, r.Errors...)
	for _, u := range r.NotRead {
		out = append(out, u.note())
	}
	return out
}

// NotCheckedPrefix starts the note for each file in NotRead.
const NotCheckedPrefix = "not checked: "

func (u Unread) note() string {
	by := ""
	if u.UsedBy != "" {
		by = " (used by " + u.UsedBy + ")"
	}
	return NotCheckedPrefix + u.Path + by + ": " + u.Why
}

// unread records a file the rules wanted, once.
func (a *analyzer) unread(p, usedBy, why string) {
	if !strings.HasPrefix(p, "../") {
		p = strings.TrimPrefix(p, "./")
	}
	if a.wanted[p] {
		return
	}
	if a.wanted == nil {
		a.wanted = map[string]bool{}
	}
	a.wanted[p] = true
	a.notRead = append(a.notRead, Unread{Path: p, UsedBy: usedBy, Why: why})
}

var (
	errOutside  = errors.New("outside the repository")
	errTooLarge = fmt.Errorf("larger than %d bytes, skipped", maxFile)
)

func whyUnread(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "it is not in the repository"
	case errors.Is(err, errOutside):
		return "it is a link to outside the repository"
	case errors.Is(err, errTooLarge):
		return "it is larger than 2 MiB"
	}
	return "it could not be read"
}

// readScript reads a repository file that a step runs.
func (a *analyzer) readScript(s *step, f string) ([]byte, error) {
	f = strings.TrimPrefix(f, "./")
	b, err := a.readFile(f)
	if err != nil {
		a.unread(f, fmt.Sprintf("%s:%d", s.File, s.Line), whyUnread(err))
	}
	return b, err
}

// Options change how a scan reads a repository. The zero value is fine.
type Options struct {
	// Repo is the repository's owner/name. It decides tests such as
	// if: github.repository == 'owner/name', which copied workflows keep
	// from the repository they came from. RepoWith reads it from the
	// checkout's origin remote when it is empty; with no name, such a
	// test is reported as unclear.
	Repo string
}

// Repo scans a repository checkout: its .github/workflows directory,
// local actions those workflows use, and agent settings files.
func Repo(root string) (*Result, error) {
	return RepoWith(root, Options{})
}

// RepoWith is Repo with options.
func RepoWith(root string, o Options) (*Result, error) {
	if o.Repo == "" {
		o.Repo = originRepo(root)
	}
	st, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return FilesWith(RootOf(root), []string{root}, o)
	}
	dir := filepath.Join(root, ".github", "workflows")
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	var files []string
	var links []Unread
	for _, e := range entries {
		n := e.Name()
		if !strings.HasSuffix(n, ".yml") && !strings.HasSuffix(n, ".yaml") && !strings.HasSuffix(n, ".md") {
			continue
		}
		switch {
		case e.Type().IsRegular():
			files = append(files, filepath.Join(dir, n))
		case e.Type()&fs.ModeSymlink != 0:
			links = append(links, Unread{Path: ".github/workflows/" + n, Why: "it is a symbolic link"})
		}
	}
	sort.Strings(files)
	res, err := FilesWith(root, files, o)
	if err != nil {
		return nil, err
	}
	for _, u := range links {
		res.NotRead = append(res.NotRead, u)
		res.Notes = append(res.Notes, u.note())
	}
	return res, nil
}

var remoteRe = regexp.MustCompile(`(?m)^\s*url\s*=\s*\S*github\.com[:/]+([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?\s*$`)

// originRepo reads owner/name from .git/config's origin remote, or "".
func originRepo(root string) string {
	b, err := readLimited(filepath.Join(root, ".git", "config"))
	if err != nil {
		return ""
	}
	s := string(b)
	if i := strings.Index(s, `[remote "origin"]`); i >= 0 {
		s = s[i:]
		if j := strings.Index(s[1:], "\n["); j >= 0 {
			s = s[:j+1]
		}
		if m := remoteRe.FindStringSubmatch(s); m != nil {
			return m[1]
		}
	}
	return ""
}

// RootOf guesses the repository root for a single workflow file.
func RootOf(file string) string {
	abs, err := filepath.Abs(file)
	if err != nil {
		return filepath.Dir(file)
	}
	d := filepath.Dir(abs)
	if filepath.Base(d) == "workflows" && filepath.Base(filepath.Dir(d)) == ".github" {
		return filepath.Dir(filepath.Dir(d))
	}
	return d
}

// Files scans the given workflow files. root is used to find local
// actions and reusable workflows and to print short paths.
func Files(root string, files []string) (*Result, error) {
	return FilesWith(root, files, Options{})
}

// FilesWith is Files with options.
func FilesWith(root string, files []string, o Options) (*Result, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	a := &analyzer{root: absRoot, repo: o.Repo}
	a.readFile = func(rel string) ([]byte, error) {
		p, ok := a.inside(filepath.Join(absRoot, filepath.FromSlash(rel)))
		if !ok {
			return nil, fmt.Errorf("%s: %w", rel, errOutside)
		}
		return readLimited(p)
	}
	return a.run(root, files, readLimited)
}

// run scans the given workflow files with a prepared analyzer. readWF
// reads one workflow file by the path given in files.
func (a *analyzer) run(root string, files []string, readWF func(string) ([]byte, error)) (*Result, error) {
	res := &Result{Root: root}

	var wfs []*workflow
	byPath := map[string]*workflow{}
	// A compiled lock file is skipped when its .md source is scanned;
	// alone, it is read like any workflow, gates and all.
	hasSource := map[string]bool{}
	given := map[string]bool{}
	for _, f := range files {
		given[f] = true
	}
	for _, f := range files {
		md := strings.TrimSuffix(f, ".lock.yml") + ".md"
		if !strings.HasSuffix(f, ".lock.yml") || !given[md] {
			continue
		}
		// The .md is enough only when it keeps gh-aw's role check. With
		// roles: all, what the agent can reach depends on the compiled
		// firewall settings, so the lock is read too.
		src, err := readWF(md)
		if err != nil {
			continue
		}
		if w, ok, err := parseAgenticMarkdown(a.rel(md), src); err == nil && ok && !w.Agentic.open() {
			hasSource[f] = true
		}
	}
	failed := map[string]bool{}
	for _, f := range files {
		rel := a.rel(f)
		src, err := readWF(f)
		if err != nil {
			failed[rel] = true
			res.Errors = append(res.Errors, err.Error())
			continue
		}
		var w *workflow
		if strings.HasSuffix(f, ".md") {
			wmd, ok, err := parseAgenticMarkdown(rel, src)
			if err != nil {
				res.Errors = append(res.Errors, err.Error())
				continue
			}
			if !ok {
				continue
			}
			w = wmd
		} else {
			if strings.HasSuffix(f, ".lock.yml") && isGeneratedLock(src) && hasSource[f] {
				res.Generated = append(res.Generated, rel)
				continue
			}
			w, err = parseWorkflow(rel, src)
			if err != nil {
				failed[rel] = true
				res.Errors = append(res.Errors, err.Error())
				continue
			}
		}
		res.Files = append(res.Files, rel)
		wfs = append(wfs, w)
		byPath[rel] = w
	}

	// Reusable workflows in this repository take their triggers and
	// secrets from the jobs that call them.
	callers := map[string][]context{}
	for _, w := range wfs {
		for _, j := range w.Jobs {
			if !strings.HasPrefix(j.Uses, "./") {
				if j.Uses != "" {
					a.unread(j.Uses, fmt.Sprintf("%s:%d", w.Path, j.Line), "it is in another repository")
				}
				continue
			}
			target, ok := a.localPath(strings.SplitN(j.Uses, "@", 2)[0])
			if !ok {
				a.unread(j.Uses, fmt.Sprintf("%s:%d", w.Path, j.Line), "it is outside the repository")
				continue
			}
			ctx := context{Triggers: w.Triggers, CallerJob: j, CallerWF: w, Secrets: map[string]string{}}
			if j.InheritAll {
				ctx.SecretsAll = true
			}
			for name, v := range byName(j.Secrets) {
				if names, all := secretNames(v.Text); len(names) > 0 || all {
					ctx.Secrets[name] = strings.Join(names, ", ")
				}
			}
			callers[target] = append(callers[target], ctx)
			if _, loaded := byPath[target]; !loaded {
				src, err := a.readFile(target)
				if err != nil {
					a.unread(target, fmt.Sprintf("%s:%d", w.Path, j.Line), whyUnread(err))
					continue
				}
				cw, err := parseWorkflow(target, src)
				if err != nil {
					a.unread(target, fmt.Sprintf("%s:%d", w.Path, j.Line), "it is not a workflow that can be parsed")
					continue
				}
				byPath[target] = cw
				wfs = append(wfs, cw)
				res.Files = append(res.Files, target)
			}
		}
	}

	resolveWorkflowRuns(wfs)
	dispatched := a.findDispatches(wfs)

	hasAgent := false
	for _, w := range wfs {
		if w.Agentic != nil {
			a.checkAgentic(w)
			hasAgent = true
			continue
		}
		own := []trigger{}
		onlyCall := true
		for _, t := range w.Triggers {
			if t.Event != "workflow_call" {
				own = append(own, t)
				onlyCall = false
			}
		}
		var ctxs []context
		if len(own) > 0 {
			ctxs = append(ctxs, context{Triggers: own, SecretsAll: true})
		}
		ctxs = append(ctxs, callers[w.Path]...)
		for _, d := range dispatched[w.Path] {
			out := startOutsider
			ctxs = append(ctxs, context{Triggers: []trigger{{Event: d.Event, Upstream: &out, DispatchedBy: d.From}}, SecretsAll: true, Dispatched: d.From})
		}
		if len(ctxs) == 0 && onlyCall && len(w.Triggers) > 0 {
			ctxs = append(ctxs, context{Triggers: w.Triggers, SecretsAll: true, Unknown: true})
		}
		before := a.agents
		for _, c := range ctxs {
			for _, j := range w.Jobs {
				if j.Uses != "" {
					continue
				}
				a.analyzeJob(w, j, c)
			}
		}
		if len(ctxs) > 1 {
			a.agents = before + (a.agents-before)/len(ctxs)
		}
		if a.agents > before {
			hasAgent = true
		}
	}
	if hasAgent {
		a.checkAgentSettings()
	}

	res.Agents = a.agents
	res.Findings = dedupe(a.findings)
	for _, u := range a.notRead {
		if !failed[u.Path] { // Errors has the others
			res.NotRead = append(res.NotRead, u)
			a.notes = append(a.notes, u.note())
		}
	}
	res.Notes = uniq(a.notes)
	sort.SliceStable(res.Findings, func(i, j int) bool {
		fi, fj := res.Findings[i], res.Findings[j]
		if fi.Severity != fj.Severity {
			return fi.Severity > fj.Severity
		}
		if fi.Path != fj.Path {
			return fi.Path < fj.Path
		}
		if fi.Line != fj.Line {
			return fi.Line < fj.Line
		}
		return fi.Rule < fj.Rule
	})
	return res, nil
}

func readLimited(p string) ([]byte, error) {
	st, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", p)
	}
	if st.Size() > maxFile {
		return nil, fmt.Errorf("%s: %w", p, errTooLarge)
	}
	return os.ReadFile(p)
}

// isGeneratedLock spots compiled GitHub Agentic Workflows. Their .md
// source is scanned instead: the compiler adds a firewall and a key proxy
// that the lock file's agent command alone does not show. The marks sit
// in the comment block at the top, whose first lines can be long.
func isGeneratedLock(src []byte) bool {
	head := src
	if len(head) > 64<<10 {
		head = head[:64<<10]
	}
	var top strings.Builder
	for _, l := range strings.Split(string(head), "\n") {
		t := strings.TrimSpace(l)
		if t != "" && !strings.HasPrefix(t, "#") {
			break
		}
		top.WriteString(t)
		top.WriteString("\n")
	}
	h := top.String()
	if strings.Contains(h, "# gh-aw-metadata:") {
		return true
	}
	return strings.Contains(h, "gh-aw") && strings.Contains(strings.ToLower(h), "do not edit")
}

// resolveWorkflowRuns works out who can start the runs each workflow_run
// trigger follows, from those workflows' own triggers. A run that follows
// only pushes, schedules or manual runs can't be caused by an outsider. A
// pull_request run from a fork does lead to a workflow_run with secrets.
func resolveWorkflowRuns(wfs []*workflow) {
	// GitHub follows every workflow with the name, so keep them all.
	byName := map[string][]*workflow{}
	for _, w := range wfs {
		if w.Agentic != nil {
			continue
		}
		keys := []string{w.Path, filepath.Base(w.Path)}
		if w.Name != "" {
			keys = append(keys, w.Name)
		}
		seen := map[string]bool{}
		for _, k := range keys {
			if !seen[k] {
				seen[k] = true
				byName[k] = append(byName[k], w)
			}
		}
	}
	// classOf is who can start w's runs; ok is false when part of the
	// answer is not in the repository.
	var classOf func(w *workflow, depth int) (startClass, bool)
	followed := func(names []string, depth int) (startClass, bool) {
		if depth > 4 || len(names) == 0 {
			return startOutsider, false
		}
		c := startTrusted
		for _, n := range names {
			ups := byName[n]
			if len(ups) == 0 {
				return startOutsider, false
			}
			for _, up := range ups {
				uc, ok := classOf(up, depth+1)
				if !ok {
					return startOutsider, false
				}
				if uc == startForkPR {
					uc = startOutsider // the follow-up run has secrets
				}
				if uc > c {
					c = uc
				}
			}
		}
		return c, true
	}
	classOf = func(w *workflow, depth int) (startClass, bool) {
		best := startTrusted
		for _, t := range w.Triggers {
			c := classify(t)
			if t.Event == "workflow_run" {
				var ok bool
				if c, ok = followed(t.Workflows, depth); !ok {
					return startOutsider, false
				}
			}
			if c > best {
				best = c
			}
		}
		return best, true
	}
	for _, w := range wfs {
		for i := range w.Triggers {
			t := &w.Triggers[i]
			if t.Event != "workflow_run" || len(t.Workflows) == 0 {
				continue
			}
			for _, n := range t.Workflows {
				if len(byName[n]) == 0 {
					t.UpstreamMissing = append(t.UpstreamMissing, n)
				}
			}
			if len(t.UpstreamMissing) > 0 {
				continue
			}
			if c, ok := followed(t.Workflows, 0); ok {
				t.Upstream = &c
			}
		}
	}
}

// dispatch is a run another workflow sends to this one.
type dispatch struct {
	From  string // where it is sent: path:line (job)
	Event string // workflow_dispatch or repository_dispatch
}

var (
	// ghRunRe is gh workflow run, with any flags before workflow or
	// after run (gh --repo "$GITHUB_REPOSITORY" workflow run --ref main x).
	ghRunRe      = regexp.MustCompile(`\bgh` + ghFlags + `\s+workflow\s+run` + ghFlags + `\s+["']?([\w./${}-]+)["']?`)
	ghRepoFlagRe = regexp.MustCompile(`(?:-R|--repo)[= ]+["']?([^\s"']+)`)
	// wfDispatchURLRe is the REST path that dispatches a workflow, as
	// gh api, curl or any client writes it.
	wfDispatchURLRe = regexp.MustCompile(`repos/(\$\{\{[^}]*\}\}|\$\{?GITHUB_REPOSITORY\}?|[^/\s"']+/[^/\s"']+)/actions/workflows/([^/\s"']+)/dispatches`)
	// repoDispatchURLRe is the REST path for a repository_dispatch.
	repoDispatchURLRe = regexp.MustCompile(`repos/(\$\{\{[^}]*\}\}|\$\{?GITHUB_REPOSITORY\}?|[^/\s"']+/[^/\s"']+)/dispatches\b`)
	// A value after ":" counts only when quoted, so a JS variable
	// (event_type: process.env.KIND) reads as unknown.
	eventTypeRe    = regexp.MustCompile(`event_type["']?\s*(?:=\s*\\?["']?([\w.:/-]+)|:\s*\\?["']([\w.:/-]+))`)
	jsWorkflowIDRe = regexp.MustCompile(`workflow_id\s*:\s*['"\x60]([^'"\x60]+)['"\x60]`)
	jsEventTypeRe  = regexp.MustCompile(`event_type\s*:\s*['"\x60]([^'"\x60]+)['"\x60]`)
	jsRepoRe       = regexp.MustCompile(`\brepo\s*:\s*['"]([^'"]+)['"]`)
	jsOwnerRe      = regexp.MustCompile(`\bowner\s*:\s*['"]([^'"]+)['"]`)
)

// ghFlags matches gh flags, each with or without a value.
const ghFlags = `(?:\s+--?[\w-]+(?:[= ](?:"[^"]*"|'[^']*'|[^\s"'-]\S*))?)*`

// dispatchTarget is one dispatch found in a step: a workflow by name or
// file ("" when it can't be read), or a repository_dispatch event type
// ("" when it can't be read).
type dispatchTarget struct {
	Event    string
	Workflow string
	Type     string
}

// stepDispatches finds the dispatches a step sends to this repository:
// gh workflow run, gh api or curl to the dispatch endpoints,
// createWorkflowDispatch and createDispatchEvent in actions/github-script,
// and repository-dispatch actions. A dispatch to another repository is
// left out; one that may be to this one is kept.
func (a *analyzer) stepDispatches(st *step) ([]dispatchTarget, int) {
	var out []dispatchTarget
	other := 0 // dispatches read as going to another repository
	// Text the step runs: its script, github-script code, and the
	// repository scripts it starts.
	var blobs []string
	if run := stripShellComments(st.Run); run != "" {
		blobs = append(blobs, strings.ReplaceAll(run, "\\\n", " "))
	}
	isScript := matchRepo(st.Uses, "actions/github-script")
	if isScript {
		blobs = append(blobs, st.With["script"].Text)
	}
	blobs = append(blobs, a.stepScriptFiles(st)...)
	for _, b := range blobs {
		for _, line := range strings.Split(b, "\n") {
			if m := ghRunRe.FindStringSubmatch(line); m != nil {
				if r := ghRepoFlagRe.FindStringSubmatch(line); len(r) == 0 || a.maybeSameRepo(r[1]) {
					out = append(out, dispatchTarget{Event: "workflow_dispatch", Workflow: readable(m[1])})
				} else {
					other++
				}
			}
			for _, m := range wfDispatchURLRe.FindAllStringSubmatch(line, -1) {
				if a.maybeSameRepo(m[1]) {
					out = append(out, dispatchTarget{Event: "workflow_dispatch", Workflow: readable(m[2])})
				} else {
					other++
				}
			}
			if strings.Contains(line, "/actions/workflows/") {
				continue
			}
			for _, m := range repoDispatchURLRe.FindAllStringSubmatch(line, -1) {
				if a.maybeSameRepo(m[1]) {
					t := ""
					if e := eventTypeRe.FindStringSubmatch(b); e != nil {
						t = readable(e[1] + e[2])
					}
					out = append(out, dispatchTarget{Event: "repository_dispatch", Type: t})
				} else {
					other++
				}
			}
		}
		for _, arg := range jsCallArgs(b, "createWorkflowDispatch") {
			if !a.jsSameRepo(arg) {
				other++
				continue
			}
			wf := ""
			if w := jsWorkflowIDRe.FindStringSubmatch(arg); w != nil {
				wf = readable(w[1])
			}
			out = append(out, dispatchTarget{Event: "workflow_dispatch", Workflow: wf})
		}
		for _, arg := range jsCallArgs(b, "createDispatchEvent") {
			if !a.jsSameRepo(arg) {
				other++
				continue
			}
			t := ""
			if e := jsEventTypeRe.FindStringSubmatch(arg); e != nil {
				t = readable(e[1])
			}
			out = append(out, dispatchTarget{Event: "repository_dispatch", Type: t})
		}
	}
	for _, act := range []string{"peter-evans/repository-dispatch"} {
		if !matchRepo(st.Uses, act) {
			continue
		}
		if r := strings.TrimSpace(st.With["repository"].Text); r != "" && !a.maybeSameRepo(r) {
			other++
			continue
		}
		out = append(out, dispatchTarget{Event: "repository_dispatch", Type: readable(st.With["event-type"].Text)})
	}
	for _, act := range workflowDispatchActions {
		if !matchRepo(st.Uses, act) {
			continue
		}
		if r := strings.TrimSpace(st.With["repo"].Text); r != "" && !a.maybeSameRepo(r) {
			other++
			continue
		}
		out = append(out, dispatchTarget{Event: "workflow_dispatch", Workflow: readable(st.With["workflow"].Text)})
	}
	// Catch-all: dispatch words in what the step runs that no form above
	// settled. The step may start any workflow that listens for either
	// event, so each is reported as unclear.
	if len(out) == 0 && other == 0 {
		hit := false
		for _, b := range blobs {
			if dispatchMarkRe.MatchString(b) {
				hit = true
			}
		}
		if hit || isDispatchAction(st) {
			out = append(out, dispatchTarget{Event: "workflow_dispatch"}, dispatchTarget{Event: "repository_dispatch"})
		}
	}
	return out, other
}

var (
	// dispatchMarkRe is any sign that a step sends a dispatch.
	// Event names alone (a check of context.eventName) and the words
	// "workflow run" in prose send nothing, so they don't count.
	dispatchMarkRe          = regexp.MustCompile(`(?i)/dispatches\b|createWorkflowDispatch|createDispatchEvent|\bgh` + ghFlags + `\s+workflow\s+run\b`)
	workflowDispatchActions = []string{"benc-uk/workflow-dispatch", "the-actions-org/workflow-dispatch", "aurelien-baudet/workflow-dispatch", "convictional/trigger-workflow-and-wait", "lasith-kg/dispatch-workflow"}
)

func isDispatchAction(st *step) bool {
	u := usesRepo(st.Uses)
	if matchRepo(st.Uses, "peter-evans/slash-command-dispatch") {
		// It dispatches only for commenters with this permission, write
		// when not set. A value set at run time may let anyone in, so
		// it counts as a dispatch (reported as unclear, like every one).
		p := strings.ToLower(strings.TrimSpace(st.With["permission"].Text))
		switch {
		case p == "none", p == "read", p == "triage":
			return true
		case strings.Contains(p, "${{"):
			return true
		}
		return false
	}
	return u != "" && (strings.Contains(u, "dispatch") || strings.Contains(u, "trigger-workflow"))
}

// stepScriptFiles reads the repository scripts a step runs.
func (a *analyzer) stepScriptFiles(st *step) []string {
	var files []string
	for _, m := range scriptFileRe.FindAllStringSubmatch(st.Run, -1) {
		files = append(files, m[1])
	}
	if matchRepo(st.Uses, "actions/github-script") {
		for _, m := range requireRe.FindAllStringSubmatch(st.With["script"].Text, -1) {
			files = append(files, m[1]+m[2])
		}
	}
	var out []string
	for _, f := range files {
		if b, err := a.readScript(st, f); err == nil {
			out = append(out, string(b))
		}
	}
	return out
}

// jsCallArgs gives the text inside the object passed to each call of
// name in JavaScript, matching braces to any depth, so expressions and
// template strings inside it don't cut it short.
func jsCallArgs(b, name string) []string {
	var out []string
	for i := 0; ; {
		j := strings.Index(b[i:], name)
		if j < 0 {
			return out
		}
		k := i + j + len(name)
		i = k
		rest := strings.TrimLeft(b[k:], " \t\r\n")
		if !strings.HasPrefix(rest, "(") {
			continue
		}
		rest = strings.TrimLeft(rest[1:], " \t\r\n")
		if !strings.HasPrefix(rest, "{") {
			out = append(out, "") // a variable: nothing to read
			continue
		}
		depth := 0
		for n, c := range rest {
			if c == '{' {
				depth++
			} else if c == '}' {
				depth--
				if depth == 0 {
					out = append(out, rest[1:n])
					break
				}
			}
		}
		if depth != 0 {
			out = append(out, rest[1:]) // unbalanced: read what is there
		}
	}
}

// readable keeps a fixed name and gives "" for one set at run time.
func readable(v string) string {
	v = strings.Trim(strings.TrimSpace(v), `"'`)
	if v == "" || strings.Contains(v, "${{") || strings.Contains(v, "$") || strings.Contains(v, "{") {
		return ""
	}
	return v
}

// maybeSameRepo reports whether a repository written in a dispatch may be
// this one: an expression for the current repository, this repository's
// name, or any fixed name when this repository's name isn't known.
func (a *analyzer) maybeSameRepo(v string) bool {
	v = strings.Trim(v, `"'`)
	if sameRepo(v, a.repo) || strings.Contains(v, "{owner}/{repo}") || strings.Contains(v, ":owner/:repo") {
		return true
	}
	if strings.Contains(v, "$") || strings.Contains(v, "{") {
		return true // set at run time: can't prove it's another repository
	}
	return a.repo == ""
}

// jsSameRepo judges the owner and repo of a github-script call.
func (a *analyzer) jsSameRepo(args string) bool {
	if strings.Contains(args, "...context.repo") {
		return true
	}
	r := jsRepoRe.FindStringSubmatch(args)
	if r == nil {
		return true // context.repo or a variable
	}
	o := jsOwnerRe.FindStringSubmatch(args)
	if o == nil {
		return a.repo == "" || strings.EqualFold(r[1], a.repo[strings.Index(a.repo, "/")+1:])
	}
	return a.maybeSameRepo(o[1] + "/" + r[1])
}

// findDispatches finds jobs that outsiders can start and that send a
// workflow_dispatch or repository_dispatch to this repository, and maps
// each workflow that run would start to where it is sent from. A target
// that can't be read (a name set at run time) maps to every workflow
// that listens for that event. One hop only.
func (a *analyzer) findDispatches(wfs []*workflow) map[string][]dispatch {
	byName := map[string][]*workflow{}
	for _, w := range wfs {
		for _, k := range []string{filepath.Base(w.Path), w.Path, w.Name} {
			if k != "" {
				byName[k] = append(byName[k], w)
			}
		}
	}
	listens := func(w *workflow, event, typ string) bool {
		for _, t := range w.Triggers {
			if t.Event != event {
				continue
			}
			if event != "repository_dispatch" || typ == "" || len(t.Types) == 0 {
				return true
			}
			for _, ty := range t.Types {
				if ty == typ {
					return true
				}
			}
		}
		return false
	}
	out := map[string][]dispatch{}
	add := func(src, dst *workflow, d dispatch) {
		if dst == src || dst.Agentic != nil {
			return
		}
		for _, x := range out[dst.Path] {
			if x == d {
				return
			}
		}
		out[dst.Path] = append(out[dst.Path], d)
	}
	for _, w := range wfs {
		if w.Agentic != nil {
			continue
		}
		var events []string
		for _, t := range w.Triggers {
			if classify(t) == startOutsider {
				events = append(events, t.Event)
			}
		}
		if len(events) == 0 {
			continue
		}
		for _, j := range w.Jobs {
			open := false
			for _, e := range events {
				if ok, _ := a.gateFor(j.If, nil, e); ok {
					continue
				}
				if ok, _ := a.neededGate(w, j, map[string]bool{}, e); ok {
					continue
				}
				open = true
			}
			if !open {
				continue
			}
			for i := range j.Steps {
				st := &j.Steps[i]
				targets, _ := a.stepDispatches(st)
				for _, t := range targets {
					d := dispatch{From: fmt.Sprintf("%s:%d (job %q)", w.Path, st.Line, j.ID), Event: t.Event}
					var cands []*workflow
					if t.Workflow != "" {
						cands = byName[t.Workflow]
						if len(cands) == 0 {
							cands = byName[filepath.Base(t.Workflow)]
						}
					}
					if len(cands) == 0 {
						// A name set at run time, a numeric id or a file
						// not found: any listener may be the one started.
						cands = wfs
					}
					for _, dst := range cands {
						if listens(dst, t.Event, t.Type) {
							add(w, dst, d)
						}
					}
				}
			}
		}
	}
	return out
}

// rel turns a path into a slash path relative to the root.
func (a *analyzer) rel(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return filepath.ToSlash(p)
	}
	r, err := filepath.Rel(a.root, abs)
	if err != nil || strings.HasPrefix(r, "..") {
		return filepath.ToSlash(p)
	}
	return filepath.ToSlash(r)
}

// inside resolves symlinks in p and reports whether the result is still
// in the repository, so that a link cannot make the scan read other files.
func (a *analyzer) inside(p string) (string, bool) {
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil {
		return p, true // missing files fail when read
	}
	rootReal, err := filepath.EvalSymlinks(a.root)
	if err != nil {
		rootReal = a.root
	}
	r, err := filepath.Rel(rootReal, resolved)
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) || filepath.IsAbs(r) {
		return "", false
	}
	return resolved, true
}

// localPath resolves a "./x" reference to a clean path inside the root,
// following symlinks. ok is false if it would leave the repository.
func (a *analyzer) localPath(ref string) (string, bool) {
	ref = strings.SplitN(ref, "@", 2)[0]
	clean := filepath.Clean(filepath.FromSlash(strings.TrimPrefix(ref, "./")))
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || filepath.IsAbs(clean) {
		return "", false
	}
	if _, ok := a.inside(filepath.Join(a.root, clean)); !ok {
		return "", false
	}
	return filepath.ToSlash(clean), true
}

func joinRel(dir, name string) string { return dir + "/" + name }

func dedupe(in []Finding) []Finding {
	seen := map[string]bool{}
	var out []Finding
	for i := range in {
		f := in[i]
		f.fill()
		k := fmt.Sprintf("%s|%s|%d|%s", f.Rule, f.Path, f.Line, f.Via)
		if seen[k] {
			// Same place seen through two callers: keep the worse one.
			for o := range out {
				ok := fmt.Sprintf("%s|%s|%d|%s", out[o].Rule, out[o].Path, out[o].Line, out[o].Via)
				if ok == k && f.Severity > out[o].Severity {
					out[o] = f
				}
			}
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
}

// checkAgentic looks at a GitHub Agentic Workflows markdown file.
func (a *analyzer) checkAgentic(w *workflow) {
	a.agents++
	ag := w.Agentic
	open := ag.open()
	var outsiderEvents []string
	for _, t := range w.Triggers {
		if classify(t) == startOutsider {
			outsiderEvents = append(outsiderEvents, eventLabel(t))
		}
	}
	if open && len(outsiderEvents) > 0 && !a.ignoredLine(w, ag.RolesLine, RuleAgenticRoles) {
		a.add(Finding{
			Rule: RuleAgenticRoles, Severity: Medium, where: where{w.Path, ag.RolesLine, "", "", "agentic workflow", ""},
			Title: "This agentic workflow lets anyone start it",
			Why:   []string{"roles: all removes the check that the user has write access", "started by " + strings.Join(outsiderEvents, ", ")},
			Fix:   "Remove roles: all, or list the roles that may start it. Keep writes behind safe-outputs.",
		})
	}
	if wr, _ := w.Perms.write(); wr && len(outsiderEvents) > 0 && !a.ignoredLine(w, 1, RuleAgenticRoles) {
		a.add(Finding{
			Rule: RuleAgenticRoles, Severity: Low, where: where{w.Path, 1, "", "", "agentic workflow", ""},
			Title: "This agentic workflow gives the agent write permissions",
			Why:   []string{"permissions: " + strings.Join(w.Perms.writeScopes(), ", ") + " while it reads text anyone can write"},
			Fix:   "Give the agent read permissions and make changes through safe-outputs.",
		})
	}
}

func (a *analyzer) ignoredLine(w *workflow, line int, rule string) bool {
	for _, l := range []int{line, line - 1} {
		if l >= 1 && l <= len(w.Lines) && ignoreMatches(w.Lines[l-1], rule) {
			return true
		}
	}
	for _, l := range w.Lines {
		if strings.Contains(l, "kryptcode: ignore-file") {
			return true
		}
	}
	return false
}

var (
	autoAcceptRe = regexp.MustCompile(`"autoAccept"\s*:\s*true`)
	neverAskRe   = regexp.MustCompile(`approval_policy["']?\s*=\s*["']never["']`)
)

// checkAgentSettings looks at agent settings files committed to the
// repository, which agents in CI load.
func (a *analyzer) checkAgentSettings() {
	type file struct{ path, family string }
	for _, f := range []file{{".claude/settings.json", "claude"}, {".gemini/settings.json", "gemini"}, {".codex/config.toml", "codex"}} {
		src, err := a.readFile(f.path)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				a.unread(f.path, "", whyUnread(err))
			}
			continue
		}
		s := string(src)
		var why []string
		switch f.family {
		case "claude":
			var cfg struct {
				Permissions struct {
					DefaultMode string   `json:"defaultMode"`
					Allow       []string `json:"allow"`
				} `json:"permissions"`
			}
			if err := json.Unmarshal(src, &cfg); err != nil {
				a.unread(f.path, "", "it is not JSON that can be parsed")
			} else {
				if cfg.Permissions.DefaultMode == "bypassPermissions" {
					why = append(why, "permissions.defaultMode is bypassPermissions")
				}
				for _, t := range cfg.Permissions.Allow {
					if t == "Bash" || t == "Bash(*)" || t == "Bash(:*)" {
						why = append(why, "permissions.allow includes "+t)
					}
				}
			}
		case "gemini":
			if approvalYoloRe.MatchString(s) || autoAcceptRe.MatchString(s) {
				why = append(why, "settings turn on yolo or auto-accept")
			}
			if geminiShellRe.MatchString(s) {
				why = append(why, "tools.allowed includes run_shell_command with no limit, so shell commands run without asking")
			}
		case "codex":
			if strings.Contains(s, "danger-full-access") || neverAskRe.MatchString(s) {
				why = append(why, "config uses danger-full-access or approval_policy never")
			}
		}
		if len(why) > 0 {
			a.add(Finding{
				Rule: RuleAgentConfig, Severity: Low, where: where{f.path, 1, "", "", "", ""},
				Title: "Agent settings in the repository allow everything",
				Why:   append(why, "agents that run in this repository's workflows load this file"),
				Fix:   "Keep broad permissions in your own user settings, not in the repository, or limit them to the commands the project needs.",
			})
		}
	}
}

// sameRepo reports whether a repository value names this repository: an
// expression for the current one, or its own owner/name.
func sameRepo(v, repo string) bool {
	v = strings.Trim(v, `"'`)
	if strings.Contains(v, "github.repository") || v == "$GITHUB_REPOSITORY" || v == "${GITHUB_REPOSITORY}" {
		return true
	}
	return repo != "" && strings.EqualFold(v, repo)
}

// byName goes through a map in the order of its names. Go's own order
// changes from run to run, and with it which of several equal reasons a
// finding names.
func byName[V any](m map[string]V) iter.Seq2[string, V] {
	return func(yield func(string, V) bool) {
		for _, k := range slices.Sorted(maps.Keys(m)) {
			if !yield(k, m[k]) {
				return
			}
		}
	}
}
