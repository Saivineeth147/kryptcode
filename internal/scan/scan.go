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
	"os"
	"path/filepath"
	"regexp"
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
	for _, e := range entries {
		n := e.Name()
		if e.Type().IsRegular() && (strings.HasSuffix(n, ".yml") || strings.HasSuffix(n, ".yaml") || strings.HasSuffix(n, ".md")) {
			files = append(files, filepath.Join(dir, n))
		}
	}
	sort.Strings(files)
	return FilesWith(root, files, o)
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
			return nil, fmt.Errorf("%s: outside the repository", rel)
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
	for _, f := range files {
		rel := a.rel(f)
		src, err := readWF(f)
		if err != nil {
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
				if j.Uses != "" && strings.Contains(j.Uses, ".github/workflows/") {
					a.notes = append(a.notes, fmt.Sprintf("%s:%d: job %q calls %s, which is in another repository and was not scanned", w.Path, j.Line, j.ID, j.Uses))
				}
				continue
			}
			target, ok := a.localPath(strings.SplitN(j.Uses, "@", 2)[0])
			if !ok {
				continue
			}
			ctx := context{Triggers: w.Triggers, CallerJob: j, CallerWF: w, Secrets: map[string]string{}}
			if j.InheritAll {
				ctx.SecretsAll = true
			}
			for name, v := range j.Secrets {
				if names, all := secretNames(v.Text); len(names) > 0 || all {
					ctx.Secrets[name] = strings.Join(names, ", ")
				}
			}
			callers[target] = append(callers[target], ctx)
			if _, loaded := byPath[target]; !loaded {
				if src, err := a.readFile(target); err == nil {
					if cw, err := parseWorkflow(target, src); err == nil {
						byPath[target] = cw
						wfs = append(wfs, cw)
						res.Files = append(res.Files, target)
					}
				}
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
		if hasEvent(w.Triggers, "workflow_dispatch") {
			for _, d := range dispatched[w.Path] {
				out := startOutsider
				ctxs = append(ctxs, context{Triggers: []trigger{{Event: "workflow_dispatch", Upstream: &out, DispatchedBy: d}}, SecretsAll: true, Dispatched: d})
			}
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
		return nil, fmt.Errorf("%s: larger than %d bytes, skipped", p, maxFile)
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

var (
	ghRunRe      = regexp.MustCompile(`\bgh\s+workflow\s+run\s+["']?([\w./ -]+?\.ya?ml|[\w-]+)["']?(\s|$)`)
	ghRepoFlagRe = regexp.MustCompile(`(?:-R|--repo)[= ]+["']?([^\s"']+)`)
	dispatchJSRe = regexp.MustCompile(`createWorkflowDispatch\s*\(\s*\{[^}]*workflow_id\s*:\s*['"\x60]([^'"\x60]+)['"\x60]`)
	jsRepoRe     = regexp.MustCompile(`repo\s*:\s*['"]([^'"]+)['"]`)
)

// findDispatches finds jobs that outsiders can start and that send a
// workflow_dispatch to a workflow in this repository (gh workflow run, or
// createWorkflowDispatch in actions/github-script). It maps the target's
// path to where each dispatch is sent from. One hop only.
func (a *analyzer) findDispatches(wfs []*workflow) map[string][]string {
	byName := map[string]*workflow{}
	for _, w := range wfs {
		byName[filepath.Base(w.Path)] = w
		byName[w.Path] = w
		if w.Name != "" {
			byName[w.Name] = w
		}
	}
	out := map[string][]string{}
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
				var targets []string
				if run := stripShellComments(st.Run); run != "" {
					for _, line := range strings.Split(run, "\n") {
						m := ghRunRe.FindStringSubmatch(line)
						if m == nil {
							continue
						}
						if r := ghRepoFlagRe.FindStringSubmatch(line); r != nil && !sameRepo(r[1], a.repo) {
							continue
						}
						targets = append(targets, strings.TrimSpace(m[1]))
					}
				}
				if matchRepo(st.Uses, "actions/github-script") {
					code := st.With["script"].Text
					for _, m := range dispatchJSRe.FindAllStringSubmatch(code, -1) {
						if r := jsRepoRe.FindStringSubmatch(code); r != nil && !sameRepo(r[1], a.repo) && !strings.Contains(r[1], "context.repo") {
							continue
						}
						targets = append(targets, m[1])
					}
				}
				for _, t := range targets {
					if tw, ok := byName[t]; ok && tw != w {
						out[tw.Path] = append(out[tw.Path], fmt.Sprintf("%s:%d (job %q)", w.Path, st.Line, j.ID))
					} else if tw, ok := byName[filepath.Base(t)]; ok && tw != w {
						out[tw.Path] = append(out[tw.Path], fmt.Sprintf("%s:%d (job %q)", w.Path, st.Line, j.ID))
					}
				}
			}
		}
	}
	return out
}

// sameRepo reports whether a --repo value names this repository: an
// expression for the current one, or its own owner/name.
func sameRepo(v, repo string) bool {
	v = strings.Trim(v, `"'`)
	if strings.Contains(v, "github.repository") || v == "$GITHUB_REPOSITORY" || v == "${GITHUB_REPOSITORY}" {
		return true
	}
	return repo != "" && strings.EqualFold(v, repo)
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

// checkAgentSettings looks at agent settings files committed to the
// repository, which agents in CI load.
func (a *analyzer) checkAgentSettings() {
	type file struct{ path, family string }
	for _, f := range []file{{".claude/settings.json", "claude"}, {".gemini/settings.json", "gemini"}, {".codex/config.toml", "codex"}} {
		src, err := a.readFile(f.path)
		if err != nil {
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
			if json.Unmarshal(src, &cfg) == nil {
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
			if approvalYoloRe.MatchString(strings.ToLower(s)) || strings.Contains(s, `"autoAccept": true`) || strings.Contains(s, `"autoAccept":true`) {
				why = append(why, "settings turn on yolo or auto-accept")
			}
		case "codex":
			if strings.Contains(s, "danger-full-access") || strings.Contains(s, `approval_policy = "never"`) {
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
