// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// value is a YAML scalar with the line it came from. Lists and maps are
// flattened to their text so that checks can look inside them.
type value struct {
	Text string
	Line int
}

// permissions is the GITHUB_TOKEN grant of a workflow or job.
type permissions struct {
	Set    bool              // a permissions key was present
	All    string            // read-all, write-all, or "" for a scope map
	Scopes map[string]string // scope -> read, write or none
}

// write reports whether the token can change anything. ok is false when
// no permissions key was set, so the repository default applies.
func (p permissions) write() (write, ok bool) {
	if !p.Set {
		return false, false
	}
	if p.All == "write-all" {
		return true, true
	}
	for k, v := range p.Scopes {
		if v == "write" && !billingOnly[k] {
			return true, true
		}
	}
	return false, true
}

// billingOnly scopes change nothing in the repository: id-token is
// counted apart as OIDC, and copilot-requests only lets the run use
// Copilot on the account's bill.
var billingOnly = map[string]bool{"id-token": true, "copilot-requests": true}

// weakScopes can only post comments, labels and statuses.
var weakScopes = map[string]bool{"issues": true, "pull-requests": true, "discussions": true, "statuses": true, "checks": true}

// strongWrite reports whether the token can change code, releases,
// packages, workflows or deployments.
func (p permissions) strongWrite() bool {
	if !p.Set {
		return false
	}
	if p.All == "write-all" {
		return true
	}
	for k, v := range p.Scopes {
		if v == "write" && !billingOnly[k] && !weakScopes[k] {
			return true
		}
	}
	return false
}

func (p permissions) writeScopes() []string {
	if p.All == "write-all" {
		return []string{"write-all"}
	}
	var out []string
	for k, v := range p.Scopes {
		if v == "write" && !billingOnly[k] {
			out = append(out, k+": write")
		}
	}
	sort.Strings(out)
	return out
}

type trigger struct {
	Event string
	Types []string // empty means the event's default types
	Line  int
	// Workflows are the names a workflow_run trigger follows.
	Workflows []string
	// Upstream, for workflow_run, is who can start the runs it follows,
	// once those workflows are found in the repository.
	Upstream *startClass
	// UpstreamMissing names followed workflows not found here.
	UpstreamMissing []string
	// DispatchedBy, for a workflow_dispatch that a job outsiders can
	// start sends, names that job's place.
	DispatchedBy string
}

type step struct {
	ID, Name string
	Uses     string
	Run      string
	RunLine  int
	If       string
	With     map[string]value
	Env      map[string]value
	Line     int
	File     string // the workflow it is in
	Via      string // "path:line" of the local action this step came from, if any
	// ContinueOnError is continue-on-error as written: "", a literal or
	// an expression.
	ContinueOnError string
}

func (s *step) label() string {
	switch {
	case s.Name != "":
		return s.Name
	case s.ID != "":
		return s.ID
	case s.Uses != "":
		return s.Uses
	}
	first, _, _ := strings.Cut(strings.TrimSpace(s.Run), "\n")
	if len(first) > 40 {
		first = first[:40] + "..."
	}
	return "run: " + first
}

type job struct {
	ID          string
	Name        string
	If          string
	RunsOn      string
	SelfHosted  bool
	Env         map[string]value
	Perms       permissions
	Steps       []step
	Uses        string           // reusable workflow
	With        map[string]value // inputs to a reusable workflow
	Secrets     map[string]value // secrets passed to a reusable workflow
	InheritAll  bool             // secrets: inherit
	Environment string
	Needs       []string
	Line        int
	// ContinueOnError is continue-on-error as written.
	ContinueOnError string
	// Outputs are the job's outputs: name to expression.
	Outputs map[string]value
}

type workflow struct {
	Path     string
	Name     string
	Triggers []trigger
	Env      map[string]value
	Perms    permissions
	Jobs     []*job
	Lines    []string // raw source lines, for ignore comments
	Agentic  *agenticFrontmatter
}

// agenticFrontmatter is the part of a GitHub Agentic Workflows markdown
// file that matters here.
type agenticFrontmatter struct {
	Roles      []string
	RolesLine  int
	Engine     string
	Network    string
	NetLine    int
	SafeOutput bool
}

func resolve(n *yaml.Node) *yaml.Node {
	for n != nil && n.Kind == yaml.AliasNode {
		n = n.Alias
	}
	if n != nil && n.Kind == yaml.DocumentNode && len(n.Content) > 0 {
		return resolve(n.Content[0])
	}
	return n
}

// mapPairs returns the key/value pairs of a mapping, following merge keys.
func mapPairs(n *yaml.Node) [][2]*yaml.Node {
	return mapPairsDepth(n, 0)
}

func mapPairsDepth(n *yaml.Node, depth int) [][2]*yaml.Node {
	n = resolve(n)
	if n == nil || n.Kind != yaml.MappingNode || depth > 8 {
		return nil
	}
	var out [][2]*yaml.Node
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := resolve(n.Content[i]), n.Content[i+1]
		if k.Value == "<<" && k.Tag != "!!str" {
			rv := resolve(v)
			if rv != nil && rv.Kind == yaml.SequenceNode {
				for _, m := range rv.Content {
					out = append(out, mapPairsDepth(m, depth+1)...)
				}
			} else {
				out = append(out, mapPairsDepth(v, depth+1)...)
			}
			continue
		}
		out = append(out, [2]*yaml.Node{k, v})
	}
	return out
}

func get(n *yaml.Node, key string) *yaml.Node {
	var found *yaml.Node
	for _, p := range mapPairs(n) {
		if p[0].Value == key {
			found = p[1] // later keys win, like GitHub's parser
		}
	}
	return resolve(found)
}

// text flattens a node to text: scalars as is, others re-encoded as YAML.
func text(n *yaml.Node) string {
	n = resolve(n)
	if n == nil {
		return ""
	}
	if n.Kind == yaml.ScalarNode {
		if n.Tag == "!!null" {
			return ""
		}
		return n.Value
	}
	b, err := yaml.Marshal(n)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func strMap(n *yaml.Node) map[string]value {
	out := map[string]value{}
	for _, p := range mapPairs(n) {
		v := resolve(p[1])
		line := p[0].Line
		if v != nil {
			line = v.Line
		}
		out[p[0].Value] = value{Text: text(v), Line: line}
	}
	return out
}

func strList(n *yaml.Node) []string {
	n = resolve(n)
	if n == nil {
		return nil
	}
	if n.Kind == yaml.SequenceNode {
		var out []string
		for _, c := range n.Content {
			if s := text(c); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	if s := text(n); s != "" {
		return []string{s}
	}
	return nil
}

func parsePerms(n *yaml.Node) permissions {
	n = resolve(n)
	if n == nil {
		return permissions{}
	}
	p := permissions{Set: true, Scopes: map[string]string{}}
	switch n.Kind {
	case yaml.ScalarNode:
		switch n.Value {
		case "read-all", "write-all":
			p.All = n.Value
		case "":
			// "permissions:" with nothing is the same as {}: no access.
		default:
			p.All = n.Value // an expression; treated as unknown below
		}
	case yaml.MappingNode:
		for _, kv := range mapPairs(n) {
			p.Scopes[kv[0].Value] = text(kv[1])
		}
	}
	return p
}

func parseTriggers(n *yaml.Node) []trigger {
	n = resolve(n)
	if n == nil {
		return nil
	}
	switch n.Kind {
	case yaml.ScalarNode:
		return []trigger{{Event: n.Value, Line: n.Line}}
	case yaml.SequenceNode:
		var out []trigger
		for _, c := range n.Content {
			c = resolve(c)
			if c != nil && c.Kind == yaml.ScalarNode {
				out = append(out, trigger{Event: c.Value, Line: c.Line})
			}
		}
		return out
	case yaml.MappingNode:
		var out []trigger
		for _, kv := range mapPairs(n) {
			t := trigger{Event: kv[0].Value, Line: kv[0].Line}
			t.Types = strList(get(kv[1], "types"))
			t.Workflows = strList(get(kv[1], "workflows"))
			out = append(out, t)
		}
		return out
	}
	return nil
}

func parseSteps(n *yaml.Node) []step {
	n = resolve(n)
	if n == nil || n.Kind != yaml.SequenceNode {
		return nil
	}
	var out []step
	for _, sn := range n.Content {
		sn = resolve(sn)
		if sn == nil || sn.Kind != yaml.MappingNode {
			continue
		}
		s := step{
			ID:   text(get(sn, "id")),
			Name: text(get(sn, "name")),
			Uses: localUses(text(get(sn, "uses"))),
			If:   text(get(sn, "if")),
			With: strMap(get(sn, "with")),
			Env:  strMap(get(sn, "env")),
			Line: sn.Line,

			ContinueOnError: text(get(sn, "continue-on-error")),
		}
		if r := get(sn, "run"); r != nil {
			s.Run = text(r)
			s.RunLine = r.Line
		}
		out = append(out, s)
	}
	return out
}

// localUses writes a same-repository reference with "$/" (this
// repository at the run's commit) the way "./" is written, so both are
// followed alike.
func localUses(u string) string {
	if strings.HasPrefix(u, "$/") {
		return "./" + strings.TrimPrefix(u, "$/")
	}
	return u
}

func runsOnText(n *yaml.Node) (string, bool) {
	n = resolve(n)
	if n == nil {
		return "", false
	}
	var labels []string
	switch n.Kind {
	case yaml.MappingNode:
		labels = append(labels, strList(get(n, "labels"))...)
		if g := text(get(n, "group")); g != "" {
			// Runner groups are for self-hosted or larger runners; a
			// group alone is treated as self-hosted.
			labels = append(labels, "group:"+g)
		}
	default:
		labels = strList(n)
	}
	joined := strings.Join(labels, ", ")
	self := false
	for _, l := range labels {
		ll := strings.ToLower(l)
		if ll == "self-hosted" || strings.HasPrefix(ll, "group:") {
			self = true
		}
	}
	return joined, self
}

func parseWorkflow(path string, src []byte) (*workflow, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	root := resolve(&doc)
	if root == nil || root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: not a workflow (top level is not a map)", path)
	}
	w := &workflow{
		Path:  path,
		Name:  text(get(root, "name")),
		Env:   strMap(get(root, "env")),
		Perms: parsePerms(get(root, "permissions")),
		Lines: strings.Split(string(src), "\n"),
	}
	// "on" can be read as a boolean by YAML 1.1 parsers; match both.
	for _, kv := range mapPairs(root) {
		if kv[0].Value == "on" || kv[0].Value == "true" {
			w.Triggers = parseTriggers(kv[1])
		}
	}
	for _, kv := range mapPairs(get(root, "jobs")) {
		jn := resolve(kv[1])
		if jn == nil || jn.Kind != yaml.MappingNode {
			continue
		}
		j := &job{
			ID:    kv[0].Value,
			Name:  text(get(jn, "name")),
			If:    text(get(jn, "if")),
			Env:   strMap(get(jn, "env")),
			Perms: parsePerms(get(jn, "permissions")),
			Steps: parseSteps(get(jn, "steps")),
			Uses:  localUses(text(get(jn, "uses"))),
			With:  strMap(get(jn, "with")),
			Line:  kv[0].Line,

			ContinueOnError: text(get(jn, "continue-on-error")),
			Outputs:         strMap(get(jn, "outputs")),
		}
		for i := range j.Steps {
			j.Steps[i].File = path
		}
		j.RunsOn, j.SelfHosted = runsOnText(get(jn, "runs-on"))
		j.Needs = strList(get(jn, "needs"))
		if sec := get(jn, "secrets"); sec != nil {
			if sec.Kind == yaml.ScalarNode && sec.Value == "inherit" {
				j.InheritAll = true
			} else {
				j.Secrets = strMap(sec)
			}
		}
		if env := get(jn, "environment"); env != nil {
			if env.Kind == yaml.MappingNode {
				j.Environment = text(get(env, "name"))
			} else {
				j.Environment = text(env)
			}
		}
		w.Jobs = append(w.Jobs, j)
	}
	return w, nil
}

// parseAction reads a local action.yml. It returns the steps of a
// composite action, or nil for other kinds.
func parseAction(src []byte) ([]step, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, err
	}
	runs := get(resolve(&doc), "runs")
	switch using := text(get(runs, "using")); {
	case using == "":
		return nil, errors.New("no runs.using")
	case !strings.EqualFold(using, "composite"):
		return nil, nil
	}
	return parseSteps(get(runs, "steps")), nil
}

// open reports whether roles: all lets anyone start the workflow.
func (a *agenticFrontmatter) open() bool {
	for _, r := range a.Roles {
		if strings.EqualFold(r, "all") {
			return true
		}
	}
	return false
}

// agenticOnlyKeys are settings under on: in GitHub Agentic Workflows
// that are not events.
var agenticOnlyKeys = map[string]bool{
	"roles": true, "bots": true, "skip-if-match": true, "skip-if-no-match": true,
	"stop-after": true, "reaction": true, "manual-approval": true, "status-comment": true,
	"skip-roles": true, "skip-bots": true, "forks": true, "lock-for-agent": true,
}

// agenticTriggers drops gh-aw settings from the triggers and turns a
// command trigger into the comment events it compiles to.
func agenticTriggers(ts []trigger) []trigger {
	var out []trigger
	for _, t := range ts {
		switch {
		case agenticOnlyKeys[t.Event]:
		case t.Event == "command" || t.Event == "slash_command":
			for _, e := range []string{"issues", "issue_comment", "pull_request_review_comment", "discussion_comment"} {
				out = append(out, trigger{Event: e, Line: t.Line})
			}
		default:
			out = append(out, t)
		}
	}
	return out
}

// parseAgenticMarkdown reads the YAML front matter of a GitHub Agentic
// Workflows .md file. ok is false if the file has none or no "on".
func parseAgenticMarkdown(path string, src []byte) (*workflow, bool, error) {
	s := strings.ReplaceAll(string(src), "\r\n", "\n")
	if !strings.HasPrefix(s, "---\n") {
		return nil, false, nil
	}
	end := strings.Index(s[4:], "\n---")
	if end < 0 {
		return nil, false, nil
	}
	front := s[4 : 4+end]
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(front), &doc); err != nil {
		return nil, false, fmt.Errorf("%s: front matter: %w", path, err)
	}
	root := resolve(&doc)
	if root == nil || root.Kind != yaml.MappingNode {
		return nil, false, nil
	}
	w := &workflow{
		Path:  path,
		Perms: parsePerms(get(root, "permissions")),
		Lines: strings.Split(s, "\n"),
	}
	hasOn := false
	var onNode *yaml.Node
	for _, kv := range mapPairs(root) {
		if kv[0].Value == "on" || kv[0].Value == "true" {
			w.Triggers = agenticTriggers(parseTriggers(kv[1]))
			onNode = kv[1]
			hasOn = true
		}
	}
	if !hasOn {
		return nil, false, nil
	}
	// Front matter starts on line 2 of the file.
	for i := range w.Triggers {
		w.Triggers[i].Line++
	}
	a := &agenticFrontmatter{}
	// roles sits at the top level in older files and under on: now.
	for _, n := range []*yaml.Node{root, resolve(onNode)} {
		if r := get(n, "roles"); r != nil {
			a.Roles = strList(r)
			a.RolesLine = r.Line + 1
		}
	}
	if e := get(root, "engine"); e != nil {
		if e.Kind == yaml.MappingNode {
			a.Engine = text(get(e, "id"))
		} else {
			a.Engine = text(e)
		}
	}
	if n := get(root, "network"); n != nil {
		a.Network = text(n)
		a.NetLine = n.Line + 1
	}
	a.SafeOutput = get(root, "safe-outputs") != nil
	w.Agentic = a
	return w, true, nil
}
