// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

// Package approve asks a person whether to let a request through.
package approve

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/proxy"
)

// Terminal asks at the terminal running KryptCode. Questions are asked one
// at a time; others wait their turn. No answer within Timeout means no.
type Terminal struct {
	Out     io.Writer
	Timeout time.Duration

	turn   chan struct{} // holds one token: whose turn it is to ask
	lines  chan string
	mu     sync.Mutex
	always map[string]bool
}

// NewTerminal reads answers from in, one per line.
func NewTerminal(in io.Reader, out io.Writer, timeout time.Duration) *Terminal {
	t := &Terminal{Out: out, Timeout: timeout, turn: make(chan struct{}, 1), lines: make(chan string, 16), always: map[string]bool{}}
	t.turn <- struct{}{}
	go func() {
		sc := bufio.NewScanner(in)
		for sc.Scan() {
			t.lines <- sc.Text()
		}
		close(t.lines)
	}()
	return t
}

// Approve implements proxy.Approver.
func (t *Terminal) Approve(ctx context.Context, rc *proxy.RequestContext) (bool, error) {
	key, what, scope := describe(rc)
	if t.remembered(key) {
		return true, nil
	}
	select {
	case <-t.turn:
	case <-ctx.Done():
		return false, ctx.Err()
	}
	defer func() { t.turn <- struct{}{} }()
	if t.remembered(key) { // answered while this request waited its turn
		return true, nil
	}
	// Anything typed before the question is not an answer to it.
	for drained := false; !drained; {
		select {
		case _, ok := <-t.lines:
			drained = !ok
		default:
			drained = true
		}
	}
	timer := time.NewTimer(t.Timeout)
	defer timer.Stop()
	fmt.Fprintf(t.Out, "\nkryptcode: %s\n  y = allow once, a = always allow %s until KryptCode stops, n = refuse (no answer in %s means no): ", what, scope, t.Timeout)
	for {
		select {
		case line, ok := <-t.lines:
			if !ok {
				// On Windows, Ctrl-C also ends a pending read of the console, so
				// the input can close just before KryptCode starts stopping.
				select {
				case <-ctx.Done():
					return false, t.ended(ctx)
				case <-time.After(inputEndGrace):
				}
				fmt.Fprintln(t.Out, "\n  no terminal input; refused")
				return false, nil
			}
			switch strings.ToLower(strings.TrimSpace(line)) {
			case "y", "yes":
				fmt.Fprintln(t.Out, "  allowed once")
				return true, nil
			case "a", "always":
				t.mu.Lock()
				t.always[key] = true
				t.mu.Unlock()
				fmt.Fprintf(t.Out, "  allowed; %s will not be asked again until KryptCode stops\n", scope)
				return true, nil
			case "n", "no", "":
				fmt.Fprintln(t.Out, "  refused")
				return false, nil
			default:
				fmt.Fprint(t.Out, "  answer y, a or n: ")
			}
		case <-timer.C:
			fmt.Fprintln(t.Out, "\n  no answer; refused")
			return false, nil
		case <-ctx.Done():
			return false, t.ended(ctx)
		}
	}
}

// inputEndGrace is how long an ask whose input has closed waits to see
// whether KryptCode is stopping, so it is refused for that reason.
var inputEndGrace = 300 * time.Millisecond

// ended says why an ask ended with its context and returns the context error.
func (t *Terminal) ended(ctx context.Context) error {
	if errors.Is(context.Cause(ctx), proxy.ErrShuttingDown) {
		fmt.Fprintln(t.Out, "\n  KryptCode is stopping; refused")
	} else {
		fmt.Fprintln(t.Out, "\n  the agent gave up; refused")
	}
	return ctx.Err()
}

func (t *Terminal) remembered(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.always[key]
}

// describe returns the key an "always" answer is stored under, the
// question, and what "always" covers. Everything that came from the agent
// is quoted, so control characters cannot redraw the terminal.
func describe(rc *proxy.RequestContext) (key, what, scope string) {
	agent := q(rc.Agent)
	if rc.Agent == "unknown" { // no agent sign-in configured
		agent = "an agent"
	}
	if rc.MCPTool != "" {
		key = "mcp\x00" + rc.Agent + "\x00" + rc.MCPServer + "\x00" + rc.MCPTool
		what = fmt.Sprintf("%s wants to call tool %s on MCP server %s", agent, q(rc.MCPTool), q(rc.MCPServer))
		if rc.MCPArgs != "" {
			what += "\n  arguments: " + q(rc.MCPArgs)
		}
		return key, what, fmt.Sprintf("%s calling %s", agent, q(rc.MCPTool))
	}
	key = "http\x00" + rc.Agent + "\x00" + rc.Method + "\x00" + rc.Scheme + "\x00" + rc.Host + "\x00" + strconv.Itoa(rc.Port)
	what = fmt.Sprintf("%s wants %s %s", agent, q(rc.Method), q(rc.URL))
	return key, what, fmt.Sprintf("%s sending %s to %s", agent, q(rc.Method), q(rc.Host))
}

// q shows s as is when it is plain printable text, and Go-quoted when it
// holds anything else (control characters, bidi overrides, quotes).
func q(s string) string {
	quoted := strconv.QuoteToGraphic(s)
	if quoted == `"`+s+`"` && !strings.ContainsAny(s, " ") {
		return s
	}
	return quoted
}
