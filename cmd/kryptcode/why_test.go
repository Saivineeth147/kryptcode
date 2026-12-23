// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const whyConfig = `
require_agent_auth: true
agents:
  - {name: codex, token_env: CODEX_TOKEN}
  - {name: other, token_env: OTHER_TOKEN}
secrets:
  - {name: github, from_env: GITHUB_TOKEN, hosts: [api.github.com]}
  - {name: file, from_file: file.key, hosts: [files.example.com], agents: [other]}
  - {name: inline, value: inline-FAKE-value, hosts: [files.example.com]}
  - {name: chain, from_keychain: {service: kryptcode, account: x}, hosts: [api.github.com], in: [query]}
  - {name: vault, from_keychain: {service: s, account: a}, hosts: [api.github.com], paths: [/user]}
rules:
  - {name: no-delete, hosts: [api.github.com], methods: [DELETE], action: deny}
  - {name: github, hosts: [api.github.com], action: allow}
  - {name: notion, hosts: [mcp.notion.com], action: allow}
  - {name: slow, hosts: [ask.example.com], action: ask}
mcp:
  - name: notion
    url: https://mcp.notion.com/mcp
    tools:
      - {name: reads, match: ["notion-search"], action: allow}
      - {match: ["notion-create-*"], action: ask}
graphql:
  - {name: gh, hosts: [api.github.com], paths: [/graphql], mutations: [addStar]}
`

var whySecrets = map[string]string{"GITHUB_TOKEN": "ghp-FAKE env value", "CODEX_TOKEN": "codex-agent-token", "OTHER_TOKEN": "other-agent-token"}

// runWhy runs the command and returns stdout and the error text.
func runWhy(t *testing.T, cfg string, args ...string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "file.key"), []byte("file-FAKE-value\n"), 0o600)
	p := filepath.Join(dir, "kryptcode.yaml")
	os.WriteFile(p, []byte(cfg), 0o600)
	for k, v := range whySecrets {
		t.Setenv(k, v)
	}
	old := os.Stdout
	r, w, _ := os.Pipe()
	os.Stdout = w
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	err := cmdWhy(append([]string{"--config", p}, args...))
	w.Close()
	os.Stdout = old
	out := <-done
	if err != nil {
		return out, err.Error()
	}
	return out, ""
}

func TestWhy(t *testing.T) {
	for _, c := range []struct {
		args string
		want []string // in stdout, or in the error when it starts with "!"
	}{
		{"--agent codex https://api.github.com/user", []string{"ALLOWED: GET https://api.github.com as agent codex\n", `Rule 2 "github": allow to api.github.com.`, `1 "no-delete": deny DELETE to api.github.com (different method)`, "github: kcp_github is swapped for the real value in headers", "chain: kcp_chain is swapped for the real value in the query", "vault: kcp_vault is swapped", "file: not sent (only for files.example.com; only for agent other)"}},
		{"https://api.github.com/x --agent codex", []string{"vault: not sent (only for paths /user)"}},
		{"--agent codex --method DELETE api.github.com/x", []string{"REFUSED: DELETE https://api.github.com as agent codex (policy)", `Rule 1 "no-delete": deny DELETE to api.github.com.`}},
		{"--agent codex https://evil.example", []string{"(host_not_allowed)", "No rule matches, so the default applies: deny."}},
		{"--agent codex http://ask.example.com:8080/", []string{"ASKS FIRST: GET http://ask.example.com:8080", `Rule 4 "slow": ask to ask.example.com.`, "A person must say yes"}},
		{"--agent codex notion", []string{"ALLOWED: GET https://mcp.notion.com", "--tool NAME"}},
		{"--agent codex --tool notion-search notion", []string{"ALLOWED: POST", `Tool rule 1 "reads": allow notion-search.`}},
		{"--agent codex --tool notion-create-page notion", []string{"ASKS FIRST", `Tool rule 2 "notion-tool-2": ask notion-create-*.`}},
		{"--agent codex --tool delete notion", []string{"REFUSED", "(mcp_tool_denied)", `Rule 3 "notion"`, "No tool rule of MCP server notion matches, so its default applies: deny."}},
		{"--agent codex --method POST https://api.github.com/graphql", []string{"ALLOWED", "The graphql entry gh reads requests here"}},
		{"--agent codex --graphql mutation{addStar{id}} https://api.github.com/graphql", []string{"ALLOWED"}},
		{"--agent codex --graphql mutation{deleteRef{id}} https://api.github.com/graphql", []string{"(graphql_mutation_not_allowed)", "deleteRef is not allowed"}},
		{"--agent codex --method delete https://api.github.com/", []string{"(bad_method)", "upper-case"}},
		{"--agent codex https://api.github.com/a/../b", []string{"(ambiguous_path)"}},
		{"--agent codex https://api.github.com/x?_method=DELETE", []string{"REFUSED", `Rule 1 "no-delete"`, "The _method parameter"}},
		{"--agent codex https://api.github.com/x?k=kcp_github", []string{"ALLOWED", "placeholder of github"}},
		{"--agent codex http://localhost:3000/", []string{"REFUSED", "reach localhost directly"}},
		{"--agent codex http://127.0.0.1:8787/", []string{"(loop_to_kryptcode)"}},
		{"--agent codex http://api.github.com/user", []string{"github: not sent (secrets go only over https)"}},
		{"https://api.github.com/", []string{"!--agent is required (one of codex, other)"}},
		{"--agent codx https://api.github.com/", []string{`!agent "codx" is not in the config`}},
		{"--agent codex", []string{"!usage"}},
		{"--agent codex a.com b.com", []string{"!usage"}},
		{"--agent codex --tool x --graphql y a.com", []string{"!usage"}},
		{"--agent codex --tool x https://api.github.com/", []string{"!no mcp entry"}},
		{"--agent codex ftp://api.github.com/", []string{"!must start with https"}},
	} {
		t.Run(c.args, func(t *testing.T) {
			out, errText := runWhy(t, whyConfig, strings.Fields(c.args)...)
			for _, w := range c.want {
				got := out
				if strings.HasPrefix(w, "!") {
					w, got = w[1:], errText
				} else if errText != "" {
					t.Fatalf("error: %s", errText)
				}
				if !strings.Contains(got, w) {
					t.Errorf("no %q in:\n%s", w, got)
				}
			}
		})
	}
}

// Whatever is typed, no real value comes back out.
func TestWhyNeverPrintsAKey(t *testing.T) {
	values := []string{"file-FAKE-value", "inline-FAKE-value", "codex-agent-token", "other-agent-token", "typed-UNKNOWN-value"}
	for _, v := range values {
		for _, args := range [][]string{
			{"--agent", "codex", "https://api.github.com/" + v},
			{"--agent", "codex", "https://api.github.com/x?k=" + v},
			{"--agent", "codex", "https://u:" + v + "@api.github.com/"},
			{"--agent", "codex", "https://api.github.com/%zz" + v},
			{"--agent", "codex", "https://api.github.com/x#" + v},
			{"--agent", "codex", v + "://x"},
			{"--agent", "codex", "--graphql", v, "https://api.github.com/graphql"},
			{"--agent", "codex", "--tool", v, "notion"},
		} {
			for _, js := range []bool{false, true} {
				if js {
					args = append(args, "--json")
				}
				out, errText := runWhy(t, whyConfig, args...)
				if s := out + errText; strings.Contains(s, v) {
					t.Errorf("%q prints the value:\n%s", args, s)
				}
			}
		}
	}
	// Values KryptCode knows are caught wherever they are typed.
	for _, v := range values[:4] {
		for _, args := range [][]string{{"--agent", "codex", "https://" + v}, {"--agent", v, "https://a.com"}, {"--agent", "codex", "--method", v, "https://a.com"}} {
			out, errText := runWhy(t, whyConfig, args...)
			if strings.Contains(strings.ToLower(out+errText), strings.ToLower(v)) || !strings.Contains(errText, "holds the real value of") {
				t.Errorf("%q:\n%s%s", args, out, errText)
			}
		}
	}
	key := "sk-" + strings.Repeat("a1", 15)
	if out, errText := runWhy(t, whyConfig, "--agent", "codex", key); strings.Contains(out+errText, key) || !strings.Contains(errText, "looks like a key") {
		t.Errorf("a key as the URL: %s %s", out, errText)
	}
}

func TestWhyJSON(t *testing.T) {
	out, errText := runWhy(t, whyConfig, "--agent", "codex", "--json", "https://api.github.com/user")
	var r whyReport
	if err := json.Unmarshal([]byte(out), &r); err != nil || errText != "" {
		t.Fatalf("%v %s\n%s", err, errText, out)
	}
	if r.Decision != "allow" || r.Rule == nil || r.Rule.Index != 2 || r.Rule.Name != "github" || len(r.Passed) != 1 || r.Passed[0].Differs[0] != "method" || len(r.Secrets) != 5 || !r.Secrets[0].Swapped {
		t.Fatalf("%s", out)
	}
}

func TestWhyAgentFromEnvironmentAndNoAgents(t *testing.T) {
	t.Setenv("KRYPTCODE_AGENT", "codex")
	if out, errText := runWhy(t, whyConfig, "https://api.github.com/"); !strings.Contains(out, "as agent codex") {
		t.Fatal(out, errText)
	}
	t.Setenv("KRYPTCODE_AGENT", "")
	if out, errText := runWhy(t, "rules:\n  - {hosts: [a.com], action: allow}\n", "https://a.com"); !strings.Contains(out, "ALLOWED: GET https://a.com as agent unknown") {
		t.Fatal(out, errText)
	}
}
