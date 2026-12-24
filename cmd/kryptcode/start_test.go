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
	codexDir := filepath.Join(t.TempDir(), "codex")
	codexFile := filepath.Join(t.TempDir(), "codex")
	if err := os.Mkdir(codexDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(codexFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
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
		{[]string{"bash", "-c", "echo 'a; codex'"}, ""},
		{[]string{"bash", "-c", "git commit -m \"codex; or not\""}, ""},
		{[]string{"python3", "-c", "import codex"}, ""},
		{[]string{"perl", "-e", "print codex"}, ""},
		{[]string{"bash", "-c", `aider --message "$1"`, "_", "use codex here"}, ""},
		{split("tmux new -s codex"), ""},
		{split("claude -p codex"), ""},
		{split("git clone codex"), ""},
		{split("gh pr list"), ""},
		// on a server somewhere else
		{split("codex --remote ws://h:1"), refused},
		{split("codex --remote=unix:// resume"), refused},
		{split("codex exec --remote ws://h:1 hi"), refused},
		{split("codex app-server proxy"), refused},
		{split("codex app-server proxy --sock /x"), refused},
		// behind another program, the option has to be there already
		{split("npx codex"), refused},
		{split("npx codex --no-daemon"), ""},
		{split("npx --no-daemon codex"), refused},
		{split("npx -y @openai/codex@latest resume"), refused},
		{split("npx -y @openai/codex@latest --no-daemon resume"), ""},
		{split("npx -p @openai/codex codex"), refused},
		{split("npx --package @openai/codex codex"), refused},
		{split("npx --package=@openai/codex codex"), refused},
		{split("npx -p @openai/codex --no-daemon codex"), refused},
		{split("npx -p @openai/codex codex --no-daemon"), ""},
		{split("npx -p @openai/codex codex exec hi"), ""},
		{split("npx -p @openai/codex -- codex"), refused},
		{split("npx -p @openai/codex -- codex --no-daemon"), ""},
		{[]string{"npx", "-p", "@openai/codex", "-c", "codex --no-daemon"}, ""},
		{split("npm exec --package=@openai/codex -- codex --no-daemon"), ""},
		{split("npx -c codex"), refused},
		{split("npx codex --remote ws://h:1"), refused},
		{split("npx codex app-server proxy"), refused},
		{split("env A=b codex"), refused},
		{split("env A=b codex --no-daemon resume"), ""},
		{split("env -i codex"), refused},
		{split("time codex"), refused},
		{split("timeout 5 codex exec hi"), ""},
		{split("rlwrap codex"), refused},
		{split("rlwrap codex -- --no-daemon"), refused},
		{split("rlwrap list codex"), refused},
		{split("op run -- codex"), refused},
		{split("op run -- codex --no-daemon"), ""},
		{split("direnv exec . codex"), refused},
		{split("mise exec -- codex"), refused},
		{split("uvx codex"), refused},
		{split("script -q /dev/null codex"), refused},
		{[]string{"script", "-qc", "codex resume", "/dev/null"}, refused},
		{split("xargs codex"), refused},
		{split("unbuffer codex"), refused},
		{split("firejail codex"), refused},
		{split("docker run img codex"), refused},
		{split("docker run img /nowhere/bin/codex"), refused},
		{split("node /nowhere/codex.js"), refused},
		{split("something-new codex"), refused},
		// inside a command line
		{split("sh -c codex"), refused},
		{split("sh -c codex --no-daemon"), refused}, // that is $0, not an option of codex
		{[]string{"sh", "-c", "$(codex)"}, refused},
		{[]string{"bash", "-lc", "cd x && FOO=1 /opt/bin/codex resume"}, refused},
		{[]string{"bash", "-c", "codex; echo --no-daemon"}, refused},
		{[]string{"bash", "-c", "codex\necho --no-daemon"}, refused},
		{[]string{"bash", "-c", "codex 'fix it'"}, refused},
		{[]string{"bash", "-c", "codex fix it"}, refused},
		{[]string{"bash", "-c", "rlwrap codex"}, refused},
		{[]string{"bash", "-c", "op run -- codex"}, refused},
		{[]string{"sh", "-c", "npx @openai/codex@latest"}, refused},
		{[]string{"sh", "-c", "npx -p @openai/codex codex"}, refused},
		{[]string{"sh", "-c", "codex --remote unix:// --no-daemon"}, refused},
		{[]string{"env", "bash", "-c", "codex"}, refused},
		{[]string{"rlwrap", "sh", "-c", "cd x; codex"}, refused},
		{[]string{"docker", "run", "img", "codex resume"}, refused},
		{[]string{"bash", "-c", `X=1 "/opt/my tools/codex" resume`}, refused},
		{[]string{"bash", "-c", `if true; then codex; fi`}, refused},
		{[]string{"bash", "-c", `out="$(cd x; codex)" && echo "$out"`}, refused},
		{[]string{"bash", "-c", "out=`codex`"}, refused},
		{[]string{"bash", "-c", `bash -c "codex"`}, refused},
		{[]string{"bash", "-c", "xargs -I{} sh -c 'cd {}; codex'"}, refused},
		{[]string{"tmux", "new", "cd x; codex"}, refused},
		{[]string{"tmux", "new", "-s", "codex", "codex"}, refused},
		{[]string{"su", "me", "-c", "codex"}, refused},
		{[]string{"bash", "-c", `eval "codex hi"`}, refused},
		{[]string{"bash", "-c", "-l", "codex hi"}, refused},
		{[]string{"sh", "-c", `exec "$@"`, "sh", "codex"}, refused},
		{[]string{"env", "-S", "codex hi"}, refused},
		{[]string{"xterm", "-e", "codex hi"}, refused},
		{split("script --command=codex /dev/null"), refused},
		{split("npx --call=codex"), refused},
		{split("cmd /c codex.cmd"), refused},
		{[]string{"cmd", "/c", `C:\npm\codex.cmd resume`}, refused},
		{split("cmd /c codex --no-daemon"), ""},
		{split("pwsh -Command codex"), refused},
		{split("pwsh -Command codex --no-daemon"), ""},
		{split("npm exec codex"), refused},
		{split("npm exec codex --no-daemon"), refused}, // npm keeps it
		{split("npm exec -- codex"), refused},
		{split("npm exec -- codex --no-daemon"), ""},
		{split("npm exec codex -- --no-daemon"), ""},
		{[]string{"bash", "-c", "codex --no-daemon resume"}, ""},
		{[]string{"bash", "-c", "rlwrap codex --no-daemon"}, ""},
		{[]string{"bash", "-c", "codex exec 'hi'"}, ""},
		// only the word
		{[]string{"bash", "-c", `claude -p "compare with codex"`}, ""},
		{[]string{"bash", "-c", "cat docs/codex.md; ls codex"}, ""},
		{[]string{"bash", "-c", "echo 'a; codex'"}, ""},
		{[]string{"bash", "-c", "git commit -m \"codex; or not\""}, ""},
		{[]string{"python3", "-c", "import codex"}, ""},
		{split("tmux new -s codex"), ""},
		{split("claude -p codex"), ""},
		{split("git clone codex"), ""},
		{[]string{"claude", "-p", "codex is great, compare it"}, ""},
		{[]string{"aider", "--message", "codex is great, compare it"}, ""},
		{[]string{"aider", "--message", "please add codex support"}, ""},
		{[]string{"aider", "docs/agents/codex.md", "--read=/src/codex"}, ""},
		{[]string{"my-agent", "https://github.com/openai/codex"}, ""},
		{[]string{"my-agent", "--dir", codexDir}, ""},
		{split("degit openai/codex"), ""},
		{split("npm install -g @openai/codex"), ""},
		{split("sudo npm i @openai/codex@latest"), ""},
		{split("brew upgrade codex"), ""},
		{split("find . -name codex"), ""},
		{split("env PATH=/opt/codex gh pr list"), ""},
		{split("kryptcode exec --agent codex -- codex"), ""},
		{split("bash run.sh"), ""},
		{split("npx cowsay hi"), ""},
		{split("npm run start"), ""},
		// Grok
		{split("grok"), "grok --no-leader"},
		{split("grok -p hi"), "grok --no-leader -p hi"},
		{split("gork"), "gork --no-leader"},
		{split("grok --no-leader"), ""},
		{split("grok --version"), ""},
		{split("grok --leader"), refused},
		{split("grok agent --leader stdio"), refused},
		{split("npx @xai-official/grok"), refused},
		{split("npx @xai-official/grok --no-leader"), ""},
		{split("rlwrap grok"), refused},
		{split("rlwrap grok --leader --no-leader"), refused},
		{split("sh -c grok"), refused},
		{[]string{"sh", "-c", "grok --no-leader -p hi"}, ""},
		// OpenCode 2 has a background server
		{split("opencode"), "opencode --standalone"},
		{split("opencode run hi"), "opencode --standalone run hi"},
		{split("opencode ."), "opencode --standalone ."},
		{split("opencode --standalone run hi"), ""},
		{split("opencode run --standalone hi"), ""},
		{split("opencode --version"), ""},
		{split("opencode serve --port 4096"), ""},
		{split("opencode service start"), ""},
		{split("opencode auth login"), ""},
		{split("opencode --server http://h:1"), refused},
		{split("opencode run --server=http://h:1 hi"), refused},
		{split("opencode run --attach http://h:1 hi"), refused},
		{split("opencode attach http://h:1"), refused},
		{split("opencode --print-logs attach http://h:1"), refused},
		{split("opencode --log-level DEBUG attach http://h:1"), refused},
		{split("opencode --standalone run please attach it"), ""},
		{split("npx @opencode/cli"), refused},
		{split("npx @opencode/cli --standalone"), ""},
		{split("npx opencode-ai"), ""}, // version 1
		{split("sh -c opencode"), refused},
		{[]string{"sh", "-c", "opencode --standalone run hi"}, ""},
		{split("sh -c claude"), ""},
		// background sessions of Claude Code
		{split("claude --bg hi"), refused},
		{split("claude -p --background hi"), refused},
		{split("claude agents"), refused},
		{split("claude --verbose agents"), refused},
		{split("claude -d agents"), refused},
		{split("claude --settings x.json --model y agents --json"), refused},
		{split("claude -- agents"), refused},
		{split("claude attach 1a2b"), refused},
		{split("claude respawn --all"), refused},
		{split("claude --worktree x --tmux"), refused},
		{split("claude --worktree --tmux=classic hi"), refused},
		{split("claude --continue --desktop"), refused},
		{split("npx @anthropic-ai/claude-code --verbose agents"), refused},
		{[]string{"sh", "-c", "claude attach 1a2b"}, refused},
		{split("claude -p agents"), ""},
		{split("claude --name agents"), ""},
		{split("claude --agents {} hi"), ""},
		{split("claude stop 1a2b"), ""},
		{[]string{"claude", "-p", "what do agents do"}, ""},
		{split("claude -- --bg"), ""},
		{split("npx @anthropic-ai/claude-code --bg hi"), refused},
		{[]string{"sh", "-c", "cd x && claude --bg hi"}, refused},
		// Muse needs a choice about its sandbox
		{split("muse"), refused},
		{split("muse exec hi"), refused},
		{split("muse -- --yolo"), refused},
		{split("muse --sandbox-network"), refused},
		{split("muse --sandbox-network default"), refused},
		{split("muse --sandbox-network=default"), refused},
		{split("muse --sandbox-network enabled --sandbox-network x"), refused},
		{split("npx muse"), refused},
		{split("rlwrap muse"), refused},
		{split("sh -c muse"), refused},
		{[]string{"sh", "-c", "muse exec hi"}, refused},
		{[]string{"sh", "-c", "muse --sandbox-network enabled"}, ""},
		{split("rlwrap muse --sandbox-network enabled"), ""},
		{split("muse --sandbox-network enabled"), ""},
		{split("muse --sandbox-network restricted"), ""},
		{split("muse exec --sandbox-network=proxy-only hi"), ""},
		{split("muse exec --disable-sandbox hi"), ""},
		{split("muse --yolo"), ""},
		{split("muse plugins list"), ""},
		{split("claude -p muse"), ""},
	} {
		in := strings.Join(c.argv, " ")
		got, note, err := ownProcess(c.argv, nil, knows)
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
		if got, note, err := ownProcess(split(s), nil, knows); err != nil || strings.Join(got, " ") != s || !strings.Contains(note, "daemon stop") {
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
		got, _, err := ownProcess([]string{bin, "hi"}, env, knows)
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

// OpenCode 1 has no background server, and does not know the option.
func TestOwnProcessOpenCode1(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in for OpenCode is a shell script")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	env := os.Environ()
	bin := filepath.Join(dir, "opencode")
	for version, want := range map[string]string{"1.19.6": "", "opencode v2.6.7": " --standalone", "10.0.1": " --standalone", "broken": " --standalone"} {
		if err := os.WriteFile(bin, []byte("#!/bin/sh\necho "+version+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		if got, _, err := ownProcess([]string{bin, "run", "hi"}, env, knows); err != nil || strings.Join(got, " ") != bin+want+" run hi" {
			t.Errorf("%s: %q %v", version, got, err)
		}
		if _, _, err := ownProcess([]string{"sh", "-c", "opencode run hi"}, env, knows); (err == nil) != (want == "") {
			t.Errorf("%s in a command line: %v", version, err)
		}
		if _, _, err := ownProcess([]string{bin, "attach", "http://localhost:1"}, env, knows); err == nil {
			t.Errorf("%s: attach was accepted", version)
		}
	}
}

// Every way to a background session of Claude Code, at every place in its
// arguments and behind everything that can start it.
func TestClaudeBackgroundSessions(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	blocked := [][]string{
		{"agents"},
		{"agents", "--json"},
		{"attach"},
		{"attach", "1a2b"},
		{"respawn"},
		{"respawn", "--all"},
		{"respawn", "1a2b"},
		{"--bg"},
		{"--bg", "hi"},
		{"--bg=x"},
		{"--background", "hi"},
		{"--tmux"},
		{"--tmux=classic", "hi"},
		{"--desktop"},
	}
	// "@" stands for what is blocked
	places := []string{
		"@", "--verbose @", "-d @", "--debug @", "-c @", "--model y @", "--model=y @", "-d --model y @", "--settings x.json --model y @",
		"--mcp-config a.json b.json @", "--resume 1a2b @", "--continue --verbose @", "--dangerously-skip-permissions @", "--new-option @", "hi @",
		"@ --verbose", "--model y @ --verbose", "-n one @", "--name one @", "--agent one @", "-- @",
	}
	args := func(place string, what []string) []string {
		var out []string
		for _, a := range strings.Fields(place) {
			if a == "@" {
				out = append(out, what...)
			} else {
				out = append(out, a)
			}
		}
		return out
	}
	// How a shell gets the arguments: as they are, or in three kinds of quotes.
	joined := func(open, end string) func([]string) string {
		return func(args []string) string {
			var b strings.Builder
			for _, a := range args {
				b.WriteString(" " + open + a + end)
			}
			return b.String()
		}
	}
	plain := joined("", "")
	after := func(words ...string) func([]string) []string {
		return func(args []string) []string { return append(append([]string{}, words...), args...) }
	}
	line := func(before string, quote func([]string) string, words ...string) func([]string) []string {
		return func(args []string) []string { return append(append([]string{}, words...), before+quote(args)) }
	}
	const pkg = "@anthropic-ai/claude-code"
	starters := map[string]func([]string) []string{
		"claude":            after("claude"),
		"path":              after("/usr/local/bin/claude"),
		"home":              after("~/.local/bin/claude"),
		"version":           after("/home/me/.local/share/claude/versions/2.1.358"),
		"windows":           after(`C:\npm\claude.cmd`),
		"windows exe":       after(`C:\Users\me\.local\bin\claude.exe`),
		"cli.js itself":     after("/usr/lib/node_modules/" + pkg + "/cli.js"),
		"node":              after("node", "/usr/lib/node_modules/"+pkg+"/cli.js"),
		"node, relative":    after("node", "node_modules/"+pkg+"/cli.js"),
		"node, options":     after("node", "--no-warnings", "--max-old-space-size=4096", "/x/node_modules/"+pkg+"/cli.js"),
		"node, windows":     after(`C:\node\node.exe`, `C:\npm\node_modules\@anthropic-ai\claude-code\cli.js`),
		"node, bin":         after("node", "/usr/local/bin/claude"),
		"bun":               after("bun", "/x/node_modules/"+pkg+"/cli.mjs"),
		"npx":               after("npx", pkg),
		"npx -y, version":   after("npx", "-y", pkg+"@latest"),
		"npx --":            after("npx", "--", pkg),
		"npx claude":        after("npx", "claude"),
		"npx -p":            after("npx", "-p", pkg, "claude"),
		"npx --package=":    after("npx", "--package="+pkg, "--", "claude"),
		"npx -c":            line("claude", plain, "npx", "-p", pkg, "-c"),
		"npx --call=":       func(a []string) []string { return []string{"npx", "--call=claude" + plain(a)} },
		"npm exec --":       after("npm", "exec", "--", "claude"),
		"npm exec, package": after("npm", "exec", "--package="+pkg, "--", "claude"),
		"npm exec name --":  after("npm", "exec", pkg, "--"),
		"pnpm dlx":          after("pnpm", "dlx", pkg),
		"yarn dlx":          after("yarn", "dlx", pkg),
		"bunx":              after("bunx", pkg),
		"env":               after("env", "A=b", "claude"),
		"env -S":            line("claude", plain, "env", "-S"),
		"timeout":           after("timeout", "5", "claude"),
		"sudo":              after("sudo", "-u", "me", "claude"),
		"op run":            after("op", "run", "--", "claude"),
		"docker":            after("docker", "run", "-it", "img", "claude"),
		"script":            line("claude", plain, "script", "-qc"),
		"xterm":             line("claude", plain, "xterm", "-e"),
		"tmux":              line("claude", plain, "tmux", "new"),
		"sh -c":             line("claude", plain, "sh", "-c"),
		"sh -c, path":       line("cd x && A=b exec /opt/bin/claude", plain, "bash", "-lc"),
		"sh -c, npx":        line("npx "+pkg, plain, "sh", "-c"),
		"sh -c, node":       line("node /x/"+pkg+"/cli.js", plain, "sh", "-c"),
		"sh -c, 'quotes'":   line("claude", joined("'", "'"), "sh", "-c"),
		`sh -c, "quotes"`:   line("claude", joined(`"`, `"`), "sh", "-c"),
		"sh -c, $'quotes'":  line("claude", joined("$'", "'"), "bash", "-c"),
		`sh -c, $"quotes"`:  line("claude", joined(`$"`, `"`), "bash", "-c"),
		"sh -c, after $'":   line(`echo $'it\'s done'; claude`, plain, "bash", "-c"),
		"sh -c, in $()": func(a []string) []string {
			return []string{"bash", "-c", `x="$(echo $'a\')'; claude` + plain(a) + `)"`}
		},
		"sh -c, $@":   after("sh", "-c", `exec claude "$@"`, "sh"),
		"sh -c, ${@}": after("sh", "-c", `claude ${@}`, "sh"),
		"cmd":         after("cmd", "/c", "claude"),
		"pwsh":        after("pwsh", "-Command", "claude"),
	}
	n := 0
	for name, start := range starters {
		for _, place := range places {
			for _, what := range blocked {
				if place == "-- @" && strings.HasPrefix(what[0], "-") {
					continue // behind a -- this is the prompt
				}
				argv := start(args(place, what))
				if _, _, err := ownProcess(argv, nil, knows); err == nil {
					t.Errorf("%s: %q was accepted", name, argv)
				}
				n++
			}
		}
		for _, fine := range []string{
			"", "hi", "--verbose", "-p agents", "-p attach", "--print respawn", "-p --verbose attach", "--model y -p respawn", "--name attach", "-n respawn", "--agent agents",
			"stop 1a2b", "logs 1a2b", "rm 1a2b", "mcp list", "--agents {}", "attachment", "-- --bg", "-- --desktop", "--worktree x",
		} {
			argv := start(strings.Fields(fine))
			if _, _, err := ownProcess(argv, nil, knows); err != nil {
				t.Errorf("%s: %q was refused: %v", name, argv, err)
			}
		}
	}
	t.Logf("%d starts refused", n)
	for _, argv := range [][]string{
		{"sh", "-c", `claude "$1"`, "sh", "attach"},
		{"sh", "-c", `claude "$2" "${3}"`, "sh", "x", "--verbose", "respawn"},
	} {
		if _, _, err := ownProcess(argv, nil, knows); err == nil {
			t.Errorf("%q was accepted", argv)
		}
	}
	for _, argv := range [][]string{
		{"claude", "-p", "attach the file"},
		{"claude", "please respawn"},
		{"sh", "-c", "claude 'attach the file'"},
		{"sh", "-c", `claude -p "$1"`, "sh", "attach"},
		{"sh", "-c", `echo "$@"; claude`, "sh", "attach"},
		{"cat", "/x/node_modules/" + pkg + "/cli.js", "attach"},
	} {
		if _, _, err := ownProcess(argv, nil, knows); err != nil {
			t.Errorf("%q was refused: %v", argv, err)
		}
	}
}
