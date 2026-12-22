// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
)

type hookOutput struct {
	Message  string `json:"systemMessage"`
	Specific struct {
		Event   string `json:"hookEventName"`
		Context string `json:"additionalContext"`
	} `json:"hookSpecificOutput"`
}

// runHook runs the hook with exactly environ and returns what it printed.
func runHook(t *testing.T, environ []string) (out string, err error) {
	t.Helper()
	for _, kv := range os.Environ() { // t.Setenv puts each one back
		k, v, _ := strings.Cut(kv, "=")
		if k != "" && !strings.EqualFold(k, "SystemRoot") { // Windows needs it for sockets
			t.Setenv(k, v)
			os.Unsetenv(k)
		}
	}
	for _, kv := range environ {
		k, v, _ := strings.Cut(kv, "=")
		t.Setenv(k, v)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	err = cmdHook([]string{"session-start"})
	os.Stdout = old
	w.Close()
	b, _ := io.ReadAll(r)
	return string(b), err
}

func TestHookSessionStart(t *testing.T) {
	path, _ := doctorSetup(t)
	const known = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
	const odd = "plain-words-value" // under a name that says nothing: not recognized
	on := agentEnviron(t, path, "CLAUDE_PLUGIN_ROOT=/x", "KRYPTCODE_CONFIG="+path)
	off := append(without(on, "HTTPS_PROXY", "https_proxy", "KRYPTCODE_AGENT"), "OPENAI_API_KEY="+known)
	for name, tc := range map[string]struct {
		env  []string
		want string // exactly what the model is told
		msg  string
	}{
		"on":                       {on, contextOn, "KryptCode is on for this session (agent a)."},
		"on, real key":             {append(on[:len(on):len(on)], "GITHUB_TOKEN="+known), contextOn + contextRealKeys, "GITHUB_TOKEN looks like a real credential"},
		"on, key not recognizable": {append(on[:len(on):len(on)], "MY_THING="+odd), contextOn, "KryptCode is on for this session (agent a)."},
		"off":                      {off, contextNotOn, "KryptCode is not protecting this session"},
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := runHook(t, tc.env)
			if err != nil {
				t.Fatal(err)
			}
			var out hookOutput
			if err := json.Unmarshal([]byte(raw), &out); err != nil {
				t.Fatalf("%q: %v", raw, err)
			}
			if out.Specific.Event != "SessionStart" || out.Specific.Context != tc.want || !strings.Contains(out.Message, tc.msg) {
				t.Errorf("%s", raw)
			}
			if strings.Contains(raw, known) || strings.Contains(raw, odd) || strings.Contains(raw, "tok-a") {
				t.Errorf("a value was printed: %s", raw)
			}
		})
	}
	// Whatever the state, nothing may call the environment's credentials
	// placeholders as a whole, and the model must hear to keep them secret.
	for _, c := range []string{contextOn, contextOn + contextRealKeys, contextNotOn} {
		if strings.Contains(strings.ToLower(c), "credentials in the environment are placeholders") || !strings.Contains(c, "real and secret") {
			t.Errorf("model context: %s", c)
		}
	}
}

// Grok shows only a failed hook's first line; Muse hides the environment;
// Copilot passes text to the model and shows nothing.
func TestHookOtherAgents(t *testing.T) {
	path, _ := doctorSetup(t)
	on := agentEnviron(t, path, "GROK_HOOK_EVENT=session_start", "KRYPTCODE_CONFIG="+path)
	if out, err := runHook(t, on); out != "" || err != nil {
		t.Errorf("grok, on: %q %v", out, err)
	}
	if out, err := runHook(t, without(on, "HTTPS_PROXY", "https_proxy")); out != "" || err == nil {
		t.Errorf("grok, off: %q %v", out, err)
	}
	cp := agentEnviron(t, path, "COPILOT_CLI=1", "KRYPTCODE_CONFIG="+path)
	if out, err := runHook(t, cp); err != nil || !strings.HasPrefix(out, `{"additionalContext":"This session's requests go through KryptCode`) || strings.Contains(out, "Begin your next reply") {
		t.Errorf("copilot, on: %q %v", out, err)
	}
	if out, err := runHook(t, without(cp, "HTTPS_PROXY", "https_proxy")); err != nil || !strings.Contains(out, "not confirmed to run behind it") || !strings.Contains(out, "Begin your next reply") {
		t.Errorf("copilot, off: %q %v", out, err)
	}
	if out, err := runHook(t, []string{"MUSE_PLUGIN_ID=kryptcode"}); out != "" || err != nil {
		t.Errorf("muse: %q %v", out, err)
	}
}
