// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package approve

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Saivineeth147/kryptcode/internal/proxy"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type rig struct {
	t   *testing.T
	in  *io.PipeWriter
	out *syncBuf
	tm  *Terminal
}

func newRig(t *testing.T, timeout time.Duration) *rig {
	pr, pw := io.Pipe()
	t.Cleanup(func() { pw.Close() })
	out := &syncBuf{}
	return &rig{t: t, in: pw, out: out, tm: NewTerminal(pr, out, timeout)}
}

// waitFor waits until the output has n copies of s.
func (r *rig) waitFor(s string, n int) {
	r.t.Helper()
	for i := 0; i < 500; i++ {
		if strings.Count(r.out.String(), s) >= n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	r.t.Fatalf("output never had %d x %q:\n%s", n, s, r.out.String())
}

func (r *rig) answer(s string) {
	r.t.Helper()
	if _, err := io.WriteString(r.in, s+"\n"); err != nil {
		r.t.Fatal(err)
	}
}

type result struct {
	ok  bool
	err error
}

func (r *rig) ask(ctx context.Context, rc *proxy.RequestContext) chan result {
	ch := make(chan result, 1)
	go func() {
		ok, err := r.tm.Approve(ctx, rc)
		ch <- result{ok, err}
	}()
	return ch
}

func tool(name string) *proxy.RequestContext {
	return &proxy.RequestContext{Agent: "claude-code", MCPServer: "notion", MCPTool: name, MCPArgs: `{"page":"x"}`}
}

var post = &proxy.RequestContext{Agent: "codex", Method: "POST", Scheme: "https", Host: "api.example.test", Port: 443, URL: "https://api.example.test/v1/send"}

func TestAnswers(t *testing.T) {
	r := newRig(t, 10*time.Second)
	ctx := context.Background()
	cases := []struct {
		answers []string
		want    bool
	}{
		{[]string{"y"}, true},
		{[]string{"YES "}, true},
		{[]string{"n"}, false},
		{[]string{""}, false},
		{[]string{"maybe", "y"}, true},
	}
	for i, c := range cases {
		ch := r.ask(ctx, post)
		r.waitFor("codex wants POST https://api.example.test/v1/send", i+1)
		for _, a := range c.answers {
			r.answer(a)
		}
		if got := <-ch; got.ok != c.want || got.err != nil {
			t.Errorf("%v: got %+v, want %v", c.answers, got, c.want)
		}
	}
	if !strings.Contains(r.out.String(), "answer y, a or n") {
		t.Error("no re-ask after an unknown answer")
	}
}

func TestAlways(t *testing.T) {
	r := newRig(t, 10*time.Second)
	ctx := context.Background()
	ch := r.ask(ctx, tool("create-page"))
	r.waitFor(`claude-code wants to call tool create-page on MCP server notion`, 1)
	r.waitFor(`arguments: "{\"page\":\"x\"}"`, 1)
	r.answer("a")
	if got := <-ch; !got.ok {
		t.Fatal("always answer refused")
	}
	// Same tool: no question.
	if ok, _ := r.tm.Approve(ctx, tool("create-page")); !ok {
		t.Error("remembered tool asked again or refused")
	}
	// Another tool, or the same tool for another agent: asked again.
	other := tool("create-page")
	other.Agent = "codex"
	for i, rc := range []*proxy.RequestContext{tool("delete-page"), other} {
		ch = r.ask(ctx, rc)
		r.waitFor("wants to call tool", 2+i)
		r.answer("n")
		if got := <-ch; got.ok {
			t.Errorf("%+v: allowed without asking", rc)
		}
	}
}

func TestTimeoutCancelAndEOF(t *testing.T) {
	r := newRig(t, 50*time.Millisecond)
	if ok, err := r.tm.Approve(context.Background(), post); ok || err != nil {
		t.Errorf("timeout: %v %v", ok, err)
	}
	if !strings.Contains(r.out.String(), "no answer; refused") {
		t.Error("timeout not shown")
	}

	r = newRig(t, 10*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	ch := r.ask(ctx, post)
	r.waitFor("codex wants", 1)
	cancel()
	if got := <-ch; got.ok || !errors.Is(got.err, context.Canceled) {
		t.Errorf("cancel: %+v", got)
	}

	r = newRig(t, 10*time.Second)
	r.in.Close()
	if ok, _ := r.tm.Approve(context.Background(), post); ok {
		t.Error("closed input allowed a request")
	}
}

// On Windows, Ctrl-C ends the console read too: input closing just before
// shutdown starts is refused as stopping, not as "no terminal input".
func TestInputEndsAsKryptCodeStops(t *testing.T) {
	r := newRig(t, 10*time.Second)
	ctx, cancel := context.WithCancelCause(context.Background())
	ch := r.ask(ctx, post)
	r.waitFor("codex wants", 1)
	r.in.Close()
	time.Sleep(inputEndGrace / 3)
	cancel(proxy.ErrShuttingDown)
	got := <-ch
	if got.ok || !errors.Is(got.err, context.Canceled) {
		t.Fatalf("got %+v", got)
	}
	if !strings.Contains(r.out.String(), "KryptCode is stopping; refused") || strings.Contains(r.out.String(), "no terminal input") {
		t.Fatalf("output:\n%s", r.out.String())
	}

	// input gone and nothing stopping: refused after the short wait
	r = newRig(t, 10*time.Second)
	r.in.Close()
	start := time.Now()
	if ok, err := r.tm.Approve(context.Background(), post); ok || err != nil {
		t.Fatalf("closed input: %v %v", ok, err)
	}
	if d := time.Since(start); d < inputEndGrace || d > inputEndGrace+2*time.Second {
		t.Fatalf("refused after %s", d)
	}
	if !strings.Contains(r.out.String(), "no terminal input; refused") {
		t.Fatalf("output:\n%s", r.out.String())
	}
}

func TestEarlyInputIsNotAnAnswer(t *testing.T) {
	r := newRig(t, 200*time.Millisecond)
	r.answer("y")
	time.Sleep(50 * time.Millisecond) // let the reader pick it up
	if ok, _ := r.tm.Approve(context.Background(), post); ok {
		t.Error("a line typed before the question allowed the request")
	}
}

func TestOneQuestionAtATime(t *testing.T) {
	r := newRig(t, 10*time.Second)
	ctx := context.Background()
	a := r.ask(ctx, tool("one"))
	r.waitFor("wants to call tool", 1)
	b := r.ask(ctx, tool("two"))
	time.Sleep(50 * time.Millisecond)
	if n := strings.Count(r.out.String(), "wants to call tool"); n != 1 {
		t.Fatalf("%d questions open at once", n)
	}
	r.answer("y")
	if got := <-a; !got.ok {
		t.Error("first refused")
	}
	r.waitFor("wants to call tool", 2)
	r.answer("n")
	if got := <-b; got.ok {
		t.Error("second allowed")
	}

	// A request waiting its turn is let through by an "always" answer to
	// the same question ahead of it.
	a = r.ask(ctx, tool("three"))
	r.waitFor("wants to call tool", 3)
	b = r.ask(ctx, tool("three"))
	time.Sleep(20 * time.Millisecond)
	r.answer("a")
	if ga, gb := <-a, <-b; !ga.ok || !gb.ok {
		t.Errorf("always: %+v %+v", ga, gb)
	}
	if n := strings.Count(r.out.String(), "wants to call tool"); n != 3 {
		t.Errorf("asked %d times, want 3", n)
	}
}

func TestAgentTextCannotRedrawTheTerminal(t *testing.T) {
	r := newRig(t, 50*time.Millisecond)
	rc := tool("read\x1b[2K\rfake: allowed\u202e")
	rc.MCPArgs = "\x1b]0;title\x07"
	_, _ = r.tm.Approve(context.Background(), rc)
	out := r.out.String()
	if strings.ContainsAny(out, "\x1b\r\x07\u202e") {
		t.Errorf("control characters reached the terminal: %q", out)
	}
	if !strings.Contains(out, `"read\x1b[2K\rfake: allowed\u202e"`) {
		t.Errorf("tool name not quoted: %q", out)
	}
}
