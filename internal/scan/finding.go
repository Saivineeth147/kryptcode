// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package scan

import (
	"fmt"
	"strings"
)

// Severity orders findings. The zero value is Info.
type Severity int

// Severities, lowest first.
const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

func (s Severity) String() string {
	return [...]string{"info", "low", "medium", "high", "critical"}[s]
}

// ParseSeverity reads a severity name.
func ParseSeverity(s string) (Severity, error) {
	for v := Info; v <= Critical; v++ {
		if strings.EqualFold(s, v.String()) {
			return v, nil
		}
	}
	return 0, fmt.Errorf("unknown severity %q (use info, low, medium, high or critical)", s)
}

// MarshalText writes the severity name, for JSON.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// Rule ids.
const (
	RuleOutsiderStart     = "outsider-starts-agent"
	RuleOutsiderText      = "agent-reads-outsider-text"
	RuleEventTextInPrompt = "event-text-in-prompt"
	RuleUnrestricted      = "agent-unrestricted"
	RuleOutputInShell     = "agent-output-in-shell"
	RuleLogLeak           = "agent-verbose-log"
	RuleCredFiles         = "credentials-before-agent"
	RuleSharedWorkspace   = "agent-shared-workspace"
	RulePRCode            = "agent-runs-pr-code"
	RuleLongLivedToken    = "agent-long-lived-token"
	RuleSelfHosted        = "agent-self-hosted-fork-pr"
	RuleAgentConfig       = "agent-config-unrestricted"
	RuleAgenticRoles      = "agentic-workflow-open-roles"
)

// RuleInfo describes a rule for help text and SARIF.
type RuleInfo struct {
	ID, Name, Short string
}

// Rules lists every rule.
var Rules = []RuleInfo{
	{RuleOutsiderStart, "Outsiders can start an agent", "Any GitHub user can start an AI agent that can reach secrets or a write token."},
	{RuleOutsiderText, "Agent reads outsiders' text", "Only trusted users start the agent, but it reads issue, pull request or comment text anyone can write, and it can reach secrets."},
	{RuleEventTextInPrompt, "Event text in the prompt", "Issue, pull request or comment text is pasted straight into the agent's prompt."},
	{RuleUnrestricted, "Agent has no limits", "The agent may run any command or skips its sandbox."},
	{RuleOutputInShell, "Agent output run as code", "A later step runs the agent's output as shell code."},
	{RuleLogLeak, "Verbose agent log", "Debug output puts what the agent reads into a public log."},
	{RuleCredFiles, "Credentials on disk before the agent", "A login step leaves credentials on the runner before an agent that reads outsiders' text."},
	{RuleSharedWorkspace, "Agents share a workspace", "A second agent run loads instructions the first run could rewrite."},
	{RulePRCode, "Agent runs in pull request code", "The agent runs in a checkout of the contributor's code, with secrets, so it loads their agent settings."},
	{RuleLongLivedToken, "Long-lived token for the agent", "The agent gets a stored token instead of the per-run GITHUB_TOKEN."},
	{RuleSelfHosted, "Fork pull requests on a self-hosted runner", "Pull requests from forks start an agent on a runner you keep."},
	{RuleAgentConfig, "Repository agent settings allow everything", "Agent settings in the repository turn off permission prompts for every run in CI."},
	{RuleAgenticRoles, "Agentic workflow open to everyone", "A GitHub Agentic Workflow lets any user start it."},
}

// DocsURL is where each rule is explained; the rule id is the anchor.
const DocsURL = "https://kryptcode.com/docs/scan"

// ActionRef is the KryptCode GitHub Action the fixes point to. It ships
// from the main repository, pinned to a release tag.
const ActionRef = "Saivineeth147/kryptcode/action"

// actionAdvice is the only place fix text mentions the KryptCode action.
// Set it to "" to drop the pointer; the rest of the advice stands alone.
const actionAdvice = "run the agent through " + ActionRef + ", which runs the agent without the real key in its environment, or "

// Finding is one problem found in a workflow.
type Finding struct {
	Rule     string   `json:"rule"`
	Severity Severity `json:"severity"`
	Path     string   `json:"path"`
	Line     int      `json:"line"`
	Job      string   `json:"job,omitempty"`
	Step     string   `json:"step,omitempty"`
	Agent    string   `json:"agent,omitempty"`
	Via      string   `json:"via,omitempty"`
	Title    string   `json:"title"`
	Why      []string `json:"why,omitempty"`
	Reaches  []string `json:"reaches,omitempty"`
	Fix      string   `json:"fix"`
	// Certainty is "unclear" when the finding depends on something the
	// files don't show, such as an environment's required reviewers or a
	// repository variable; Unresolved says what. Unclear findings are
	// shown apart and never fail the scan.
	Certainty  string   `json:"certainty,omitempty"`
	Unresolved []string `json:"unresolved,omitempty"`
	Kryptcode  bool     `json:"-"`
	where      `json:"-"`
}

// CertaintyUnclear marks a finding that needs a human check.
const CertaintyUnclear = "unclear"

// Unclear reports whether the finding depends on something the scan
// could not see.
func (f *Finding) Unclear() bool { return f.Certainty == CertaintyUnclear }

func (f *Finding) fill() {
	if f.Path == "" {
		f.Path, f.Line, f.Job, f.Step, f.Agent, f.Via = f.where.Path, f.where.Line, f.where.Job, f.where.Step, f.where.Agent, f.where.Via
	}
}

const keepKeysOff = "Keep real keys out of the agent's environment, so a hijacked agent cannot read them: " + actionAdvice + "move the workflow to GitHub Agentic Workflows, which keeps model keys in a separate proxy."

func fixOutsider(ag agentStep, opened bool, events []string) string {
	field := "github.event.comment.author_association"
	if len(events) > 0 {
		switch strings.SplitN(events[0], " ", 2)[0] {
		case "issues":
			field = "github.event.issue.author_association"
		case "pull_request_target":
			field = "github.event.pull_request.author_association"
		case "discussion":
			field = "github.event.discussion.author_association"
		case "pull_request_review":
			field = "github.event.review.author_association"
		}
	}
	var b strings.Builder
	switch {
	case opened && ag.Action != nil && ag.Action.Repo == "anthropics/claude-code-action":
		b.WriteString("Remove the setting that lets everyone in (allowed_non_write_users or allowed_bots), or list named users only. ")
	case opened:
		b.WriteString("Remove the setting that lets everyone in (allow-users, allow-bots or allow-bot-users), or list named users only. ")
	default:
		b.WriteString(`Let only trusted users start it, for example: if: contains(fromJSON('["OWNER","MEMBER","COLLABORATOR"]'), ` + field + `). `)
	}
	b.WriteString("Give the job only the permissions it needs. ")
	if !ag.Tools {
		b.WriteString("Check the model's answer before a later step acts on it.")
		return b.String()
	}
	b.WriteString(keepKeysOff)
	return b.String()
}

func fixOutsiderText() string {
	return "Treat issue and comment text as data: keep the agent's tools to what the job needs, with no shell and no open web access, and keep secrets out of its job. " + keepKeysOff
}

func fixInjection() string {
	return "Do not paste event text into the prompt or system prompt. Tell the agent which issue or pull request to look at and let it read the text as data. Text it reads can still steer it, so limit its tools as well."
}
