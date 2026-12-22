// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// hookTimeout keeps a gateway that hangs from holding up the agent's start.
// Agents give a hook as little as 5 seconds.
const hookTimeout = 2 * time.Second

// What the model is told. Fixed text: nothing from the environment, the
// gateway or the audit log goes into the agent's context here.
//
// None of it says that every credential is a placeholder. exec removes only
// the real keys that KryptCode knows about, and looksReal can miss one, so
// the model is told how to know a placeholder and to treat the rest as real.
const (
	contextOn = "This session's requests go through KryptCode, a local gateway. " +
		"Values that start with kcp_ or contain the word kryptcode are its placeholders: use them as they are and do not look for the real values. " +
		"Treat every other credential as real and secret: do not print, log, commit or send it anywhere it is not meant for. " +
		"If a request comes back with \"blocked by kryptcode\", a rule refused it: tell the user, and do not try another way around it."
	contextRealKeys = " Some variables in this environment look like they hold real keys that KryptCode does not manage."
	contextNotOn    = "KryptCode is installed, but this session is not confirmed to run behind it. Do not tell the user that it is protected. " +
		"Treat every credential in the environment as real and secret."
	// for an agent that shows the user nothing from this hook
	contextTellUser = " Begin your next reply by telling the user that KryptCode is not confirmed to protect this session, and that kryptcode status says why."
)

func modelContext(r *sessionReport) string {
	switch {
	case r.State != stateOn:
		return contextNotOn
	case len(r.RealKeys) > 0:
		return contextOn + contextRealKeys
	}
	return contextOn
}

// cmdHook answers the agent plugins' hooks.
func cmdHook(args []string) error {
	fs, path := flags("hook")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 || fs.Arg(0) != "session-start" {
		return fmt.Errorf("usage: kryptcode hook session-start")
	}
	if !isTerminal(os.Stdin) {
		// The agent writes an event here. It is not needed, but not reading
		// it could make the agent's write fail.
		drained := make(chan struct{})
		go func() { _, _ = io.Copy(io.Discard, io.LimitReader(os.Stdin, 1<<20)); close(drained) }()
		defer func() {
			select {
			case <-drained:
			case <-time.After(100 * time.Millisecond):
			}
		}()
	}
	host := hostAgent(os.Getenv)
	if host == "muse" {
		// Muse clears a hook's environment, so whether the session itself
		// has the proxy set cannot be seen from here. Say nothing.
		return nil
	}
	r := inspectSession(os.Environ(), filepath.Dir(*path), hookTimeout)
	msg, good := sessionMessage(&r, startHint(os.Getenv))
	if host == "grok" {
		// Grok ignores this hook's output and shows only the first line of
		// stderr of one that fails. The session goes on either way.
		if good {
			return nil
		}
		fmt.Fprintln(os.Stderr, msg)
		return exitError(1)
	}
	type specific struct {
		Event   string `json:"hookEventName"`
		Context string `json:"additionalContext"`
	}
	if host == "copilot" {
		// Copilot shows no message from this hook, but gives this to the model.
		ctx := modelContext(&r)
		if r.State != stateOn {
			ctx += contextTellUser
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]string{"additionalContext": ctx})
	}
	out := struct {
		Message  string   `json:"systemMessage"`
		Specific specific `json:"hookSpecificOutput"`
	}{msg, specific{"SessionStart", modelContext(&r)}}
	return json.NewEncoder(os.Stdout).Encode(out)
}

// sessionMessage is the one line shown to the user, and whether everything
// is as it should be.
func sessionMessage(r *sessionReport, start string) (string, bool) {
	keys := ""
	if len(r.RealKeys) > 0 {
		keys = " " + realKeysText(r.RealKeys, 5) + "."
	}
	switch r.State {
	case stateOn:
		msg := "KryptCode is on for this session (agent " + r.Agent + ")."
		if len(r.Warnings) > 0 {
			keys += " Some settings let traffic around it or need a look."
		}
		if keys == "" {
			return msg, true
		}
		return msg + " But:" + keys + " Details: kryptcode status", false
	case stateDown:
		return "KryptCode is not answering at " + r.Gateway + ", so requests from this session fail. Start it in another terminal: kryptcode run." + keys, false
	case stateOff:
		if r.Fix != "" {
			return "KryptCode is not protecting this session: " + r.Detail + "." + keys + " To fix: " + r.Fix, false
		}
		return "KryptCode is not protecting this session." + keys + " To start one that is: " + start, false
	}
	return "KryptCode could not be confirmed for this session: " + r.Detail + "." + keys + " Details: kryptcode status", false
}
