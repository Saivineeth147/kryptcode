// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestOwnProcess(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no real agent answers here
	const refused = "refused"
	split := func(s string) []string { return strings.Split(s, " ") }
	for _, c := range []struct {
		argv []string
		want string // the command that runs; "" for unchanged
	}{
		// interactive starts
		{split("codex"), "codex --no-daemon"},
		{split("/usr/local/bin/codex -m x"), "/usr/local/bin/codex --no-daemon -m x"},
		{split(`C:\npm\codex.cmd resume`), `C:\npm\codex.cmd --no-daemon resume`},
		{split("Codex.EXE"), "Codex.EXE --no-daemon"},
		{split("codex resume --last"), "codex --no-daemon resume --last"},
		{[]string{"codex", "exec the plan"}, "codex --no-daemon exec the plan"},
		{[]string{"codex", "fix the --no-daemon option"}, "codex --no-daemon fix the --no-daemon option"},
		{split("codex -- --no-daemon"), "codex --no-daemon -- --no-daemon"},
		{split("codex -- --remote"), "codex --no-daemon -- --remote"},
		{split("codex -p exec"), "codex --no-daemon -p exec"}, // a profile called exec
		{split("codex --new-option exec"), "codex --no-daemon --new-option exec"},
		{split("codex agents"), "codex --no-daemon agents"},
		{split("codex review"), "codex --no-daemon review"},
		// nothing to add
		{split("codex --no-daemon"), ""},
		{split("codex resume --no-daemon"), ""},
		{split("codex exec hi"), ""},
		{split("codex -m x --config a=b --search exec hi"), ""},
		{split("codex --model=x e hi"), ""},
		{split("codex --version"), ""},
		{split("codex login"), ""},
		{split("codex app-server --listen stdio://"), ""},
		{split("claude"), ""},
		{split("claude -p codex"), ""},
		{split("git clone codex"), ""},
		{split("gh pr list"), ""},
		// on a server somewhere else
		{split("codex --remote ws://h:1"), refused},
		{split("codex --remote=unix:// resume"), refused},
		{split("codex exec --remote ws://h:1 hi"), refused},
		// wrappers that pass arguments on
		{split("npx codex"), "npx codex --no-daemon"},
		{split("npx -y @openai/codex@latest resume"), "npx -y @openai/codex@latest --no-daemon resume"},
		{split("env A=b codex"), "env A=b codex --no-daemon"},
		{split("timeout 5 codex exec hi"), ""},
		{split("mise exec -- codex"), "mise exec -- codex --no-daemon"},
		{split("node /x/codex.js"), "node /x/codex.js --no-daemon"},
		{split("npx codex --remote ws://h:1"), refused},
		{split("npx cowsay hi"), ""},
		{split("codex sh"), "codex --no-daemon sh"},
		{split("npx codex sh"), "npx codex --no-daemon sh"},
		// command lines nothing can be added to
		{split("sh -c codex"), refused},
		{[]string{"bash", "-lc", "cd x && FOO=1 /opt/bin/codex resume"}, refused},
		{[]string{"bash", "-c", "codex; echo --no-daemon"}, refused},
		{[]string{"bash", "-c", "codex\necho --no-daemon"}, refused},
		{[]string{"sh", "-c", "npx @openai/codex@latest"}, refused},
		{[]string{"env", "bash", "-c", "codex"}, refused},
		{[]string{"cmd", "/c", "codex.cmd"}, refused},
		{[]string{"pwsh", "-Command", "codex"}, refused},
		{split("npm exec codex"), refused},
		{split("npm exec -- codex --no-daemon"), ""},
		{[]string{"bash", "-c", "codex --no-daemon resume"}, ""},
		{[]string{"bash", "-c", "codex exec 'hi'"}, ""},
		{[]string{"bash", "-c", `claude -p "compare with codex"`}, ""},
		{split("bash run.sh"), ""},
		// Grok
		{split("grok"), "grok --no-leader"},
		{split("grok -p hi"), "grok --no-leader -p hi"},
		{split("grok --no-leader"), ""},
		{split("grok --leader"), refused},
		{split("grok agent --leader stdio"), refused},
		{split("npx @xai-official/grok"), "npx @xai-official/grok --no-leader"},
		{split("sh -c grok"), refused},
		// Muse needs a choice about its sandbox
		{split("muse"), refused},
		{split("muse exec hi"), refused},
		{split("muse -- --yolo"), refused},
		{split("npx muse"), refused},
		{split("muse --sandbox-network enabled"), ""},
		{split("muse exec --sandbox-network=proxy-only hi"), ""},
		{split("muse exec --disable-sandbox hi"), ""},
		{split("muse plugins list"), ""},
		{split("claude -p muse"), ""},
	} {
		in := strings.Join(c.argv, " ")
		got, note, err := ownProcess(c.argv, nil)
		if err != nil {
			got = []string{refused}
		}
		want := c.want
		if want == "" {
			want = in
		}
		if out := strings.Join(got, " "); out != want {
			t.Errorf("%s\n runs %s\n want %s", in, out, want)
		}
		if changed := c.want != "" && c.want != refused; changed != (note != "") {
			t.Errorf("%s: note %q", in, note)
		}
	}
	for _, s := range []string{"codex remote-control", "codex app-server daemon start", "codex queue --thread a"} {
		if got, note, err := ownProcess(split(s), nil); err != nil || strings.Join(got, " ") != s || !strings.Contains(note, "daemon stop") {
			t.Errorf("%s: %q %q %v", s, got, note, err)
		}
	}
}

// Codex 0.148 to 0.155 joins a running server and has no option against it.
func TestOwnProcessOldCodex(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in for Codex is a shell script")
	}
	dir, err := os.MkdirTemp("/tmp", "kc") // t.TempDir is too long for a socket's path on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	bin := filepath.Join(dir, "codex")
	script := func(body string) {
		if err := os.WriteFile(bin, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	sock := filepath.Join(dir, "app-server-control", "app-server-control.sock")
	if err := os.Mkdir(filepath.Dir(sock), 0o700); err != nil {
		t.Fatal(err)
	}
	env := []string{"CODEX_HOME=" + dir}
	run := func() (string, error) {
		got, _, err := ownProcess([]string{bin, "hi"}, env)
		return strings.TrimPrefix(strings.Join(got, " "), bin), err
	}
	const unknown = `[ "$1 $2" = "--no-daemon --version" ] && exit 2; exit 0`

	script(unknown)
	if got, err := run(); got != " hi" || err != nil {
		t.Errorf("no server: %q %v", got, err)
	}
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	if got, err := run(); err == nil || !strings.Contains(err.Error(), "0.156") {
		t.Errorf("a server is running: %q %v", got, err)
	}
	script("exit 0")
	if got, err := run(); got != " --no-daemon hi" || err != nil {
		t.Errorf("a version with the option, server running: %q %v", got, err)
	}
	script("exit 1") // broken in some other way: not a clear no
	if got, err := run(); got != " --no-daemon hi" || err != nil {
		t.Errorf("no clear answer: %q %v", got, err)
	}
	_ = l.Close()
	script(unknown)
	if got, err := run(); got != " hi" || err != nil {
		t.Errorf("a socket nobody listens on: %q %v", got, err)
	}
}
