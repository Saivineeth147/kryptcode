// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

//go:build (linux && (amd64 || arm64)) || darwin

package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

// What the agent needs has to work inside the lock.
func TestLockKeepsTheAgentWorking(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("needs bash")
	}
	l := newLockLab(t)
	l.run()
	// As version managers do: a folder in /tmp or /run that is a link to
	// where the programs are.
	tools := filepath.Join(l.home, "tools")
	l.write("tools/mytool", "#!/bin/sh\necho mytool ran\n")
	os.Chmod(filepath.Join(tools, "mytool"), 0o755)
	shim, err := os.MkdirTemp("/tmp", "kctest-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(shim)
	os.Symlink(tools, filepath.Join(shim, "bin"))

	cmd := l.locked("sh", "-c", `
set -e
kryptcode status
echo "dir $(pwd)"
echo "key $A_KEY lock $KRYPTCODE_LOCK umask $(umask)"
mytool
echo x > new && echo x > ../.state.json && echo x > /tmp/a && mktemp && echo x > /dev/null
head -c1 /dev/urandom >/dev/null
echo "proxy $HTTPS_PROXY"
(sleep 0.01; exit 3) & wait $! || echo "child $?"
cat ~/.kryptcode/ca.pem | head -1
kryptcode refusals || true
`)
	cmd.Env = l.env("PATH=" + filepath.Join(shim, "bin") + ":" + filepath.Dir(l.self) + ":" + os.Getenv("PATH"))
	// The binary behaves as kryptcode only under that name.
	l.write("tools/kryptcode", "#!/bin/bash\nexec -a "+testCLI+" "+l.self+" \"$@\"\n")
	os.Chmod(filepath.Join(tools, "kryptcode"), 0o755)
	b, err := cmd.CombinedOutput()
	out := string(b)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{
		"KryptCode: ON for this session", "The lock is on", "dir " + l.proj, "key kcp_a lock 1 umask 00", "mytool ran", "child 3",
		"proxy http://codex:", "@127.0.0.1:", "BEGIN CERTIFICATE", "the lock hides KryptCode's config",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	for _, f := range []string{"proj/new", ".state.json"} {
		if !fileExists(filepath.Join(l.home, f)) {
			t.Errorf("%s was not written to disk", f)
		}
	}
}

type lockRefusal struct {
	name string
	prep func(t *testing.T, l *lockLab, cmd *exec.Cmd)
	want string
}

// Everything that must stop a locked start before the agent runs.
func TestLockRefusesToStart(t *testing.T) {
	for _, c := range append(systemRefusals, []lockRefusal{
		{"secret file outside", func(_ *testing.T, l *lockLab, _ *exec.Cmd) {
			l.write("elsewhere/b.key", probeSecret)
			l.edit("from_file: b.key", "from_file: ../elsewhere/b.key")
		}, "is private to KryptCode"},
		{"secret file missing", func(_ *testing.T, l *lockLab, _ *exec.Cmd) {
			l.edit("from_file: b.key", "from_file: ../none/b.key")
		}, "no such file"},
		{"audit log outside", func(_ *testing.T, l *lockLab, _ *exec.Cmd) {
			l.edit("rules: []", "rules: []\naudit_log: ../log.jsonl")
		}, "is private to KryptCode"},
		{"hard link", func(t *testing.T, l *lockLab, _ *exec.Cmd) {
			if err := os.Link(filepath.Join(l.dir, "ca-key.pem"), filepath.Join(l.home, "copy")); err != nil {
				t.Fatal(err)
			}
		}, "a hard link"},
		{"config is a link", func(_ *testing.T, l *lockLab, _ *exec.Cmd) {
			cfg := filepath.Join(l.dir, "kryptcode.yaml")
			os.Rename(cfg, filepath.Join(l.home, "dotfile.yaml"))
			os.Symlink("../dotfile.yaml", cfg)
		}, "is private to KryptCode"},
		{"config folder is a link", func(_ *testing.T, l *lockLab, _ *exec.Cmd) {
			os.Rename(l.dir, filepath.Join(l.home, "dotfiles"))
			os.Symlink("dotfiles", l.dir)
		}, "is a symbolic link that the agent could change"},
		{"working in the config folder", func(_ *testing.T, l *lockLab, cmd *exec.Cmd) {
			cmd.Dir = l.dir
		}, "has to hide"},
		{"program missing", func(_ *testing.T, _ *lockLab, cmd *exec.Cmd) {
			for i, a := range cmd.Args {
				if a == "sh" {
					cmd.Args = append(cmd.Args[:i:i], "no-such-program")
				}
			}
		}, "not found"},
		{"folder as standard input", func(t *testing.T, l *lockLab, cmd *exec.Cmd) {
			f, err := os.Open(l.home)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.Close() })
			cmd.Stdin = f
		}, "is a folder"},
		{"no home folder", func(_ *testing.T, l *lockLab, cmd *exec.Cmd) {
			cfg := filepath.Join(l.dir, "kryptcode.yaml")
			cmd.Env = append(cmd.Env, "HOME=/nonexistent", "KRYPTCODE_CONFIG="+cfg)
		}, "home folder"},
	}...) {
		t.Run(c.name, func(t *testing.T) {
			l := newLockLab(t)
			l.down = true
			l.write(".kryptcode/audit.jsonl", "")
			cmd := l.locked("sh", "-c", "touch started ../started")
			c.prep(t, l, cmd)
			out, err := cmd.CombinedOutput()
			if err == nil || !strings.Contains(string(out), c.want) || !strings.Contains(string(out), "The agent was not started") {
				t.Errorf("want %q and a refusal, got %v\n%s", c.want, err, out)
			}
			for _, d := range []string{l.home, l.proj, l.dir, "/tmp"} {
				if fileExists(filepath.Join(d, "started")) {
					t.Errorf("the agent ran and wrote to %s", d)
				}
			}
			l.noScratch()
		})
	}
}

func (l *lockLab) edit(old, text string) {
	l.t.Helper()
	p := filepath.Join(l.dir, "kryptcode.yaml")
	b, err := os.ReadFile(p)
	if err != nil || !strings.Contains(string(b), old) {
		l.t.Fatalf("%q is not in the config (%v)", old, err)
	}
	l.write(p, strings.Replace(string(b), old, text, 1))
}

// scratch returns the temporary folders of the locks that this test started.
// Others may be in use at the same time.
func (l *lockLab) scratch() []string {
	var all []string
	for _, cmd := range l.cmds {
		if cmd.Process != nil {
			dirs, _ := filepath.Glob(fmt.Sprintf("/tmp/kryptcode-lock-%d-*", cmd.Process.Pid))
			all = append(all, dirs...)
		}
	}
	return all
}

// noScratch checks that no temporary folder of this test's is left.
func (l *lockLab) noScratch() {
	l.t.Helper()
	var left []string
	for range 40 {
		if left = l.scratch(); len(left) == 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	l.t.Errorf("left behind: %q", left)
}

// The agent must not be able to swap KryptCode's folder for its own, which
// the next kryptcode run would then read with the real secrets at hand.
func TestLockFolderCannotBeReplaced(t *testing.T) {
	l := newLockLab(t)
	deep := filepath.Join(l.home, "work", "tools", "kc")
	os.MkdirAll(filepath.Dir(deep), 0o700)
	if err := os.Rename(l.dir, deep); err != nil {
		t.Fatal(err)
	}
	l.dir = deep
	l.edit("rules: []", "rules: []\nhome: .\n")
	before, _ := os.ReadFile(filepath.Join(deep, "kryptcode.yaml"))
	l.write(".bashrc", "# mine\n")
	l.write(".config/git/config", "# mine\n")
	cmd := l.cli("exec", "--config", filepath.Join(deep, "kryptcode.yaml"), "--agent", "codex", "--lock", "--", "sh", "-c", `
cd ~
mv work w2 && echo "moved work"
mv work/tools work/t2 && echo "moved tools"
mv work/tools/kc work/tools/k2 && echo "moved kc"
rm -rf work/tools/kc && echo "removed kc"
echo x > work/tools/kc/kryptcode.yaml && echo "wrote config"
echo x > work/tools/kc/new && echo "wrote new"
mv ~/.config ~/.config2 && echo "moved .config"
echo x >> ~/.bashrc && echo "wrote bashrc"
mv ~/.bashrc ~/b2 && echo "moved bashrc"
echo x > ~/.config/git/config && echo "wrote git config"
echo x > "$1" && echo "wrote kryptcode"
mv "$1" ~/k2 && echo "moved kryptcode"
grep -rl `+probeSecret[:9]+"''"+probeSecret[9:]+` ~ 2>/dev/null | grep -v '/k2$' | grep -v '/bin/kryptcode$' | sed "s/^/found a secret: /"
echo x > ~/.config/other && echo ok-other
true`, "sh", l.self)
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	for line := range strings.Lines(string(b)) {
		for _, bad := range []string{"moved ", "removed ", "wrote ", "found "} {
			if strings.HasPrefix(line, bad) {
				t.Errorf("the agent did it: %s", line)
			}
		}
	}
	if !strings.Contains(string(b), "ok-other") {
		t.Errorf("other files in .config cannot be written:\n%s", b)
	}
	if after, _ := os.ReadFile(filepath.Join(deep, "kryptcode.yaml")); !bytes.Equal(after, before) {
		t.Error("the config changed")
	}
}

// Files that run by themselves later stay read-only when the agent starts in
// a folder above them too.
func TestLockProtectsStartupFilesFromAbove(t *testing.T) {
	l := newLockLab(t)
	l.write("u/.bashrc", "# mine\n")
	l.write("u/.config/fish/config.fish", "# mine\n")
	l.write("u/dotfiles/zshrc", "# mine\n")
	l.write("u/.kryptcode/x", "") // the folder has to be there
	if err := os.Symlink("dotfiles/zshrc", filepath.Join(l.home, "u", ".zshrc")); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(l.home, "u")
	for dir, want := range map[string]string{
		l.home:                                 "",
		home:                                   "",
		filepath.Join(home, ".config"):         "",
		filepath.Join(home, ".config", "fish"): "fish",
		filepath.Join(home, "dotfiles"):        "zshrc",
	} {
		cmd := l.cli("exec", "--config", filepath.Join(l.dir, "kryptcode.yaml"), "--agent", "codex", "--lock", "--", "sh", "-c",
			`echo x >> ~/.bashrc && echo bashrc; echo x >> ~/.config/fish/config.fish && echo fish; echo x >> ~/dotfiles/zshrc && echo zshrc; true`)
		cmd.Dir = dir
		cmd.Env = append(slices.DeleteFunc(cmd.Env, func(kv string) bool { return strings.HasPrefix(kv, "HOME=") }), "HOME="+home)
		var log bytes.Buffer
		cmd.Stderr = &log
		out, err := cmd.Output()
		if err != nil || strings.TrimSpace(string(out)) != want {
			t.Errorf("in %s: wrote %q, want %q (%v)\n%s", dir, out, want, err, log.String())
		}
	}
}

// A descriptor that was open when exec was called must not lead outside.
func TestLockClosesInheritedDescriptors(t *testing.T) {
	l := newLockLab(t)
	dir, err := os.Open(l.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	key, err := os.Open(filepath.Join(l.dir, "ca-key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	defer key.Close()
	cmd := l.locked("sh", "-c", `for i in 3 4 5 6 7 8 9; do cat /proc/self/fd/$i/ca-key.pem && echo leaked $i; (eval "cat <&$i") && echo leaked $i; done; true`)
	cmd.ExtraFiles = []*os.File{dir, key, dir}
	out, err := cmd.CombinedOutput()
	if err != nil || strings.Contains(string(out), "leaked") {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestLockExitCodesAndSignals(t *testing.T) {
	l := newLockLab(t)
	for script, want := range map[string]int{"exit 0": 0, "exit 7": 7, "kill -9 $$": 255} {
		cmd := l.locked("sh", "-c", script)
		err := cmd.Run()
		if got := cmd.ProcessState.ExitCode(); got != want {
			t.Errorf("%s: exit code %d, want %d (%v)", script, got, want, err)
		}
	}
	const agent = `trap 'echo got-int; exit 4' INT; trap 'echo got-term; exit 3' TERM; trap 'echo got-hup; exit 5' HUP; trap 'echo got-quit; exit 6' QUIT; echo ready; while :; do sleep 0.02; done`
	for _, c := range []struct {
		sig   syscall.Signal
		group bool
		out   string
		code  int
	}{
		{syscall.SIGTERM, false, "got-term", 3},
		{syscall.SIGHUP, false, "got-hup", 5},
		{syscall.SIGINT, true, "got-int", 4},
		{syscall.SIGQUIT, true, "got-quit", 6},
	} {
		cmd := l.locked("sh", "-c", agent)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		out, wait := l.start(cmd)
		pid := cmd.Process.Pid
		if c.group {
			pid = -pid // as the terminal does for Ctrl-C
		}
		syscall.Kill(pid, c.sig)
		if !out.Scan() || out.Text() != c.out {
			t.Errorf("%v: got %q", c.sig, out.Text())
		}
		wait()
		if got := cmd.ProcessState.ExitCode(); got != c.code {
			t.Errorf("%v: exit code %d, want %d", c.sig, got, c.code)
		}
	}
	l.noScratch()
}

// start starts cmd and waits for the line "ready".
func (l *lockLab) start(cmd *exec.Cmd) (*bufio.Scanner, func()) {
	l.t.Helper()
	out, err := cmd.StdoutPipe()
	if err != nil {
		l.t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		l.t.Fatal(err)
	}
	guard := time.AfterFunc(20*time.Second, func() { cmd.Process.Kill() })
	sc := bufio.NewScanner(out)
	if !sc.Scan() || sc.Text() != "ready" {
		cmd.Process.Kill()
		l.t.Fatalf("the agent did not start: %q, %v", sc.Text(), cmd.Wait())
	}
	return sc, func() { cmd.Wait(); guard.Stop() }
}

// An open port on this machine is reached only if asked for.
func TestLockAllowPort(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("needs bash")
	}
	l := newLockLab(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("local-service\n"))
			c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	script := "exec 3<>/dev/tcp/127.0.0.1/" + port + " && cat <&3"
	if out, err := l.locked("bash", "-c", script).CombinedOutput(); err == nil {
		t.Errorf("reached without asking: %s", out)
	}
	cmd := l.cli("exec", "--agent", "codex", "--lock", "--lock-allow-port", port, "--", "bash", "-c", script)
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "local-service") {
		t.Errorf("%v\n%s", err, out)
	}
	if err := l.cli("exec", "--agent", "codex", "--lock-allow-port", port, "--", "true").Run(); err == nil {
		t.Error("--lock-allow-port without --lock was accepted")
	}
	var ee *exec.ExitError
	if err := l.cli("exec", "--agent", "codex", "--lock", "--lock-allow-port", "70000", "--", "true").Run(); !errors.As(err, &ee) || ee.ExitCode() != 2 {
		t.Errorf("port 70000: %v", err)
	}
}

// exec asks Codex and Grok whether they know an option. With the lock, not
// even that may run outside it: an earlier session could have replaced them.
func TestLockAsksTheAgentInside(t *testing.T) {
	l := newLockLab(t)
	l.write("tools/codex", `#!/bin/sh
[ "$KRYPTCODE_LOCK" = 1 ] || echo "$@" >> "$HOME/ran-outside"
[ "$1" = "$OLD" ] && exit 2
echo "args $*"
`)
	os.Chmod(filepath.Join(l.home, "tools", "codex"), 0o755)
	for _, c := range []struct{ old, want string }{{"none", "args --no-daemon hi"}, {"--no-daemon", "args hi"}} {
		cmd := l.locked("codex", "hi")
		cmd.Env = l.env("OLD="+c.old, "PATH="+filepath.Join(l.home, "tools")+":"+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), c.want+"\n") {
			t.Errorf("want %q, got %v\n%s", c.want, err, out)
		}
	}
	if b, err := os.ReadFile(filepath.Join(l.home, "ran-outside")); err == nil {
		t.Errorf("ran outside the lock with: %s", b)
	}
}
