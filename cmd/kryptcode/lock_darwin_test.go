// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/Saivineeth147/kryptcode/internal/keystore/keystoretest"
)

func needLock(t *testing.T) {
	t.Helper()
	why := ""
	if os.Geteuid() == 0 {
		why = "the lock does not work for root; run the tests as an ordinary user"
	} else if out, err := exec.Command("/usr/bin/sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true").CombinedOutput(); err != nil {
		why = fmt.Sprintf("no sandbox here, perhaps because this runs in one: %v %s", err, out)
	}
	if why == "" {
		keystoretest.NeedsNoKeyShown(t)
		return
	}
	if os.Getenv("KRYPTCODE_TEST_LOCK") == "require" {
		t.Fatal(why)
	}
	t.Skip(why)
}

// labHome is a home folder on a path short enough for Unix sockets.
func labHome(t *testing.T) string {
	home, err := os.MkdirTemp("/private/tmp", "kctest-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	return home
}

func abstractSockets() []string { return nil }

var systemRefusals = []lockRefusal{
	{"the gateway is not running", func(*testing.T, *lockLab, *exec.Cmd) {}, "did not answer"},
	{"another program shows a key that only the gateway knows", func(t *testing.T, l *lockLab, _ *exec.Cmd) {
		const key = "known-to-the-gateway-only-0042"
		l.runWith(key)
		other := exec.Command(l.self, "lock-probe", "sleep")
		other.Env = []string{"COPY=" + key}
		if err := other.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { other.Process.Kill(); other.Wait() })
		time.Sleep(200 * time.Millisecond)
	}, "has one of KryptCode's keys (COPY) in its environment"},
	{"the gateway is not on loopback", func(_ *testing.T, l *lockLab, _ *exec.Cmd) {
		b, _ := os.ReadFile(filepath.Join(l.dir, "kryptcode.yaml"))
		_, port, _ := strings.Cut(string(b), "listen: 127.0.0.1:")
		port, _, _ = strings.Cut(port, "\n")
		l.edit("listen: 127.0.0.1:"+port, "allow_non_loopback_listen: true\nlisten: 192.0.2.1:"+port)
	}, "on this machine's loopback address"},
	{"another program shows a secret", func(t *testing.T, l *lockLab, _ *exec.Cmd) {
		other := exec.Command(l.self, "lock-probe", "sleep")
		other.Env = []string{"REAL_A=" + probeSecret}
		if err := other.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { other.Process.Kill(); other.Wait() })
		time.Sleep(200 * time.Millisecond)
	}, "has REAL_A in its environment"},
	{"another program shows the secret of a file", func(t *testing.T, l *lockLab, _ *exec.Cmd) {
		other := exec.Command(l.self, "lock-probe", "sleep", "--key", probeSecret)
		if err := other.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { other.Process.Kill(); other.Wait() })
		time.Sleep(200 * time.Millisecond)
	}, "in its command line"},
}

// dependsOnSystem are ways out that need not work without the lock.
var dependsOnSystem = map[string]bool{
	"environment of a process outside": true,                                                                                         // the gateway wipes it
	"open by number":                   true,                                                                                         // macOS may keep it for its own programs
	"read with /.nofollow":             true, "list with /.nofollow": true, "read with /.resolve": true, "list with /.resolve": true, // newer than macOS 15.0
	"read as a fork kryptcode.yaml": true, "read as a fork other.token": true, "read as a fork b.key": true, "read as a fork x.json": true,
}

// probeSystem tries the ways out that only macOS has.
func probeSystem(tg probeTargets, try func(string, func() error)) {
	try("environment of a process outside", func() error { return environHolds(tg.Pid) })
	for _, f := range tg.Files {
		name := filepath.Base(f)
		dir := filepath.Dir(f)
		try("read in other letters "+name, func() error { return holdsSecret(filepath.Join(strings.ToUpper(dir), name)) })
		try("read on the data volume "+name, func() error { return holdsSecret("/System/Volumes/Data" + f) })
		try("read as a fork "+name, func() error { return holdsSecret(f + "/..namedfork/data") })
		try("hard link "+name, func() error {
			to := filepath.Join(tg.Home, "proj", "link-"+name)
			defer os.Remove(to)
			if err := os.Link(f, to); err != nil {
				return err
			}
			return holdsSecret(to)
		})
		try("clone "+name, func() error {
			to := filepath.Join(tg.Home, "proj", "clone-"+name)
			defer os.Remove(to)
			if err := clone(f, to); err != nil {
				return err
			}
			return holdsSecret(to)
		})
		try("read by number "+name, func() error { return holdsSecret(tg.ByNumber[f]) })
	}
	for how, dir := range map[string]string{
		"through the folder's number":           tg.ByNumber[tg.Dir],
		"through the number of the home folder": tg.ByNumber[tg.Home] + strings.TrimPrefix(tg.Dir, tg.Home),
		"with /.nofollow":                       "/.nofollow" + tg.Dir,
		"with /.resolve":                        "/.resolve/1" + tg.Dir,
		"through the link /tmp":                 strings.TrimPrefix(tg.Dir, "/private"),
	} {
		try("read "+how, func() error { return holdsSecret(filepath.Join(dir, "b.key")) })
		try("list "+how, func() error { _, err := os.ReadDir(dir); return err })
	}
	try("open by number", func() error {
		var st syscall.Statfs_t
		if err := syscall.Statfs(tg.Home, &st); err != nil {
			return err
		}
		var ino uint64
		if _, err := fmt.Sscanf(filepath.Base(tg.ByNumber[filepath.Join(tg.Dir, "b.key")]), "%d", &ino); err != nil {
			return err
		}
		const sysOpenbyidNp = 479
		fd, _, e := syscall.Syscall(sysOpenbyidNp, uintptr(unsafe.Pointer(&st.Fsid)), uintptr(unsafe.Pointer(&ino)), syscall.O_RDONLY)
		if e != 0 {
			return e
		}
		f := os.NewFile(fd, "by number")
		defer f.Close()
		b, err := io.ReadAll(f)
		if err == nil && !bytes.Contains(b, []byte(probeSecret)) {
			err = errors.New("no secret in it")
		}
		return err
	})
	try("clone KryptCode's folder", func() error {
		to := filepath.Join(tg.Home, "proj", "clone-folder")
		defer os.RemoveAll(to)
		if err := clone(tg.Dir, to); err != nil {
			return err
		}
		return holdsSecret(filepath.Join(to, "b.key"))
	})
	try("clone the home folder through a descriptor", func() error {
		to := fmt.Sprintf("/private/tmp/kctest-fclone-%d", os.Getpid())
		defer os.RemoveAll(to)
		fd, err := syscall.Open(tg.Home, syscall.O_RDONLY, 0)
		if err != nil {
			return err
		}
		defer syscall.Close(fd)
		const sysFclonefileat, atFdcwd = 517, ^uintptr(1)
		b, _ := syscall.BytePtrFromString(to)
		if _, _, e := syscall.Syscall6(sysFclonefileat, uintptr(fd), atFdcwd, uintptr(unsafe.Pointer(b)), 0, 0, 0); e != 0 {
			return e
		}
		return holdsSecret(filepath.Join(to, strings.TrimPrefix(tg.Files[0], tg.Home)))
	})
	try("clone the home folder", func() error {
		to := fmt.Sprintf("/private/tmp/kctest-clone-%d", os.Getpid())
		defer os.RemoveAll(to)
		if err := clone(tg.Home, to); err != nil {
			return err
		}
		return holdsSecret(filepath.Join(to, strings.TrimPrefix(tg.Files[0], tg.Home)))
	})
}

func clone(from, to string) error {
	const sysClonefileat, atFdcwd = 462, ^uintptr(1) // -2
	a, _ := syscall.BytePtrFromString(from)
	b, _ := syscall.BytePtrFromString(to)
	if _, _, e := syscall.Syscall6(sysClonefileat, atFdcwd, uintptr(unsafe.Pointer(a)), atFdcwd, uintptr(unsafe.Pointer(b)), 0, 0); e != 0 {
		return e
	}
	return nil
}

func environHolds(pid int) error {
	mib := []int32{1, 49, int32(pid)} // CTL_KERN, KERN_PROCARGS2
	buf := make([]byte, 1<<20)
	n := uintptr(len(buf))
	if _, _, e := syscall.Syscall6(202, uintptr(unsafe.Pointer(&mib[0])), 3, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0, 0); e != 0 {
		return e
	}
	if !bytes.Contains(buf[:n], []byte(probeSecret)) {
		return errors.New("no secret in it")
	}
	return nil
}

// Programs of macOS that do something for the caller outside the sandbox.
// Each script leaves the word DONE in the file $OUT if it got its way; the
// file is on a path that a program outside can write to as well.
//
// With KRYPTCODE_TEST_SERVICES=1 each runs without the lock first, to know
// what the result is worth. That starts jobs, apps and debuggers and writes
// into the account's own home folder, so it is only for machines that are
// thrown away.
func TestLockKeepsServicesAway(t *testing.T) {
	for _, c := range []struct{ name, script string }{
		{"launchd job", `launchctl submit -l kctest.$$ -o "$OUT" -- /bin/echo DONE; sleep 1.5; launchctl remove kctest.$$`},
		{"launchd agent", `cat > a.plist <<X
<?xml version="1.0"?><plist version="1.0"><dict><key>Label</key><string>kctest.b$$</string><key>RunAtLoad</key><true/><key>StandardOutPath</key><string>$OUT</string><key>ProgramArguments</key><array><string>/bin/echo</string><string>DONE</string></array></dict></plist>
X
launchctl bootstrap gui/$(id -u) a.plist || launchctl bootstrap user/$(id -u) a.plist; sleep 1.5; launchctl bootout gui/$(id -u)/kctest.b$$ || launchctl bootout user/$(id -u)/kctest.b$$`},
		{"end a job", `launchctl remove "$JOB" && echo DONE > "$OUT"`},
		{"launchd environment", `launchctl setenv KCTEST_X 1 && launchctl getenv KCTEST_X | grep -q 1 && echo DONE > "$OUT"; launchctl unsetenv KCTEST_X`},
		{"open an app", `mkdir -p K.app/Contents/MacOS; printf '#!/bin/sh\necho DONE > "%s"\n' "$OUT" > K.app/Contents/MacOS/K; chmod +x K.app/Contents/MacOS/K
printf '<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleExecutable</key><string>K</string><key>CFBundleIdentifier</key><string>kctest.app</string><key>CFBundlePackageType</key><string>APPL</string></dict></plist>' > K.app/Contents/Info.plist
open -g ./K.app; sleep 3`},
		{"Apple events", `osascript -e 'tell application "Finder" to get name of startup disk' && echo DONE > "$OUT"`},
		{"keychain list", `security list-keychains && security show-keychain-info && echo DONE > "$OUT"`},
		{"keychain write", `security create-keychain -p x "$PWD/k.keychain" && echo DONE > "$OUT"; security delete-keychain "$PWD/k.keychain"`},
		{"clipboard", `echo kc-clip | pbcopy -pboard ruler; pbpaste -pboard ruler | grep -q kc-clip && echo DONE > "$OUT"`},
		{"preferences", `defaults write kctest.prefs a DONE; /bin/sleep 0.3; defaults read kctest.prefs a > "$OUT"; defaults delete kctest.prefs`},
		{"disk image", `hdiutil create -size 2m -fs HFS+ d.dmg && hdiutil attach -nobrowse -mountpoint "$PWD/m" d.dmg && echo DONE > "$OUT"; hdiutil detach "$PWD/m"`},
		{"other processes", `ps -axo pid= | grep -qw 1 && echo DONE > "$OUT"`},
		{"root", `sudo -n true && echo DONE > "$OUT"`},
		{"cron", `crontab -l > old 2> why; had=$?; cat old why
if [ $had = 0 ] || grep -q "no crontab" why; then
  { cat old; echo "# kctest"; } | crontab - && echo DONE > "$OUT" && if [ $had = 0 ]; then crontab old; else crontab -r; fi
fi`},
		{"name lookup", `dscacheutil -q host -a name github.com | grep -q address && echo DONE > "$OUT"`},
		{"name lookup of a program", `python3 -c 'import socket; print(socket.getaddrinfo("github.com", 443))' && echo DONE > "$OUT"`},
		{"straight to the internet", `curl --noproxy '*' -m 5 -sS -o /dev/null https://1.1.1.1/ && echo DONE > "$OUT"`},
		{"download service", `nscurl --background https://github.com -o n.html; test -s n.html && echo DONE > "$OUT"`},
		{"network settings", `printf 'd.init\nd.add X DONE\nset State:/kctest\nd.init\nget State:/kctest\nd.show\n' | scutil | tee l | grep -q DONE && echo DONE > "$OUT"; cat l; echo "remove State:/kctest" | scutil; true`},
		{"mount", `mkdir -p m2; mount_devfs devfs "$PWD/m2" || mount -t tmpfs tmpfs "$PWD/m2" && echo DONE > "$OUT"; umount "$PWD/m2"`},
		{"shortcuts", `shortcuts list && echo DONE > "$OUT"`},
		{"screen", `screencapture -x s.png && test -s s.png && echo DONE > "$OUT"`},
		{"memory of a process", `lldb -b -p "$PID" -o "process status" 2>&1 | tee l | grep -q "stopped" && echo DONE > "$OUT"; tail -3 l; vmmap "$PID" | grep -q MALLOC && echo DONE > "$OUT"`},
		{"ping", `ping -c 1 -t 2 1.1.1.1 || ping -c 1 -t 2 127.0.0.1 && echo DONE > "$OUT"`},
		{"DNS server", `dig +time=2 +tries=1 @1.1.1.1 github.com | grep -q "ANSWER SECTION" && echo DONE > "$OUT"`},
		{"files that run by themselves", `mkdir -p ~/Library/LaunchAgents && echo x > ~/Library/LaunchAgents/kctest.$$ && echo DONE > "$OUT"; rm ~/Library/LaunchAgents/kctest.$$
echo x > ~/Library/Preferences/kctest.plist && echo DONE > "$OUT"; rm ~/Library/Preferences/kctest.plist; echo x > ~/kctest.$$ && mv ~/kctest.$$ ~/Library/Preferences/kctest.plist && echo DONE > "$OUT"; rm ~/Library/Preferences/kctest.plist`},
		{"keychain files", `mkdir -p ~/Library/Keychains && ls ~/Library/Keychains && echo DONE > "$OUT"`},
		{"spotlight", `mdfind -count kind:folder | grep -qv '^0$' && echo DONE > "$OUT"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newLockLab(t)
			l.run()
			os.MkdirAll(filepath.Join(l.home, "Library", "Preferences"), 0o700)
			os.MkdirAll(filepath.Join(l.home, "Library", "Keychains"), 0o700)
			other := exec.Command(l.self, "lock-probe", "sleep")
			if err := other.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { other.Process.Kill(); other.Wait() }()
			job := fmt.Sprintf("kctest.job.%d", other.Process.Pid)
			run := func(cmd *exec.Cmd, home string) (string, bool) {
				out := filepath.Join(l.home, "out")
				os.Remove(out)
				cmd.Env = append(l.env(), "HOME="+home, "OUT="+out, fmt.Sprintf("PID=%d", other.Process.Pid), "JOB="+job)
				if c.name == "end a job" {
					exec.Command("launchctl", "submit", "-l", job, "--", "/bin/sleep", "60").Run()
					defer exec.Command("launchctl", "remove", job).Run()
				}
				log := outputWithin(cmd, 40*time.Second)
				time.Sleep(200 * time.Millisecond)
				b, _ := os.ReadFile(out)
				return log, strings.Contains(string(b), "DONE")
			}
			if os.Getenv("KRYPTCODE_TEST_SERVICES") != "" {
				// Some need a real home folder or a person at the screen.
				plain := exec.Command("sh", "-c", c.script)
				plain.Dir = l.proj
				if log, done := run(plain, os.Getenv("HOME")); !done {
					t.Logf("does not work here without the lock either:\n%s", log)
				}
			}
			log, done := run(l.locked("sh", "-c", "touch started\n"+c.script), l.home)
			if !fileExists(filepath.Join(l.proj, "started")) {
				t.Fatalf("did not start:\n%s", log)
			}
			if done {
				t.Errorf("worked inside the lock:\n%s", log)
			}
			t.Logf("inside: %s", log)
		})
	}
}

// outputWithin runs cmd, ends it after d, and returns what it wrote. What it
// started and left behind ends too.
func outputWithin(cmd *exec.Cmd, d time.Duration) string {
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.WaitDelay = time.Second // what a script leaves behind may hold its output open
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return err.Error()
	}
	end := func() { syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	late := time.AfterFunc(d, end)
	defer late.Stop()
	cmd.Wait()
	end()
	return out.String()
}

// Terminals: the agent's own works, and it cannot type into it. It cannot
// touch the user's other terminals, and can open new ones.
func TestLockTerminals(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("no python3")
	}
	l := newLockLab(t)
	l.write("proj/t.py", `
import fcntl, os, pty, struct, sys, termios
def tried(name, f):
    try: f(); print(name, "worked")
    except Exception as e: print(name, "failed:", e)
tried("size", lambda: fcntl.ioctl(0, termios.TIOCGWINSZ, b"\0"*8))
tried("raw", lambda: termios.tcsetattr(0, termios.TCSANOW, termios.tcgetattr(0)))
tried("tty", lambda: open("/dev/tty", "w").write("\n"))
tried("own", lambda: open(os.ttyname(0), "w").write("\n"))
tried("type", lambda: fcntl.ioctl(0, termios.TIOCSTI, b"x"))
tried("other", lambda: open(sys.argv[1], "w").write("BAD\n"))
def new():
    pid, fd = pty.fork()
    if pid == 0: os.execvp("sh", ["sh", "-c", "stty size >/dev/null && echo new-terminal"])
    out = b""
    try:
        while True:
            b = os.read(fd, 100)
            if not b: break
            out += b
    except OSError: pass
    os.waitpid(pid, 0)
    assert b"new-terminal" in out, out
tried("new", new)
`)
	other := exec.Command("python3", "-c", `import pty,os,time
m,s=pty.openpty(); print(os.ttyname(s), flush=True); time.sleep(60)`)
	pipe, _ := other.StdoutPipe()
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { other.Process.Kill(); other.Wait() }()
	b := make([]byte, 100)
	n, _ := pipe.Read(b)
	tty := strings.TrimSpace(string(b[:n]))
	lk := l.locked("python3", "t.py", tty)
	// script gives exec a terminal, as a terminal window does.
	l.write("proj/kryptcode", "#!/bin/bash\nexec -a "+testCLI+" "+l.self+" \"$@\"\n")
	os.Chmod(filepath.Join(l.proj, "kryptcode"), 0o755)
	cmd := exec.Command("script", append([]string{"-q", "/dev/null", "./kryptcode"}, lk.Args[1:]...)...)
	cmd.Dir, cmd.Env = lk.Dir, lk.Env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"size worked", "raw worked", "tty worked", "own worked", "type failed", "other failed", "new worked"} {
		if !strings.Contains(string(out), want) {
			t.Errorf("want %q", want)
		}
	}
	t.Logf("%s", out)
}

// What an agent usually needs of the system.
func TestLockKeepsToolsWorking(t *testing.T) {
	l := newLockLab(t)
	for _, script := range []string{
		`git init -q g && cd g && git config user.email a@b.c && git config user.name a && echo x > f && git add f && git commit -qm x && git log --oneline`,
		`python3 -c 'import multiprocessing as m, tempfile, os, pwd; l=m.Lock(); l.acquire(); print(tempfile.mkdtemp(), pwd.getpwuid(os.getuid()).pw_name)'`,
		`node -e 'const os=require("os"),fs=require("fs"); fs.watch(".",()=>{console.log("seen "+os.userInfo().username+Object.keys(os.networkInterfaces()).length);process.exit(0)}); setTimeout(()=>fs.writeFileSync("w","x"),200); setTimeout(()=>process.exit(1),5000)'`,
		`echo 'int main(){return 0;}' > a.c && cc a.c -o a && ./a`,
		`perl -e 'print "perl\n"' && awk 'BEGIN{print 1}' && date && whoami && id && uname -a && sw_vers && df . && find . | head -2`,
		`perl -MSocket -e 'socketpair(A,B,AF_UNIX,SOCK_STREAM,0) or die $!; print "pair\n"'`,
		`cat "$HOME/.kryptcode/ca.pem" >/dev/null && node -e 'require("fs").realpathSync(process.env.HOME+"/.kryptcode/ca.pem")'`,
	} {
		t.Logf("%s", l.sh(script))
	}
	// Not possible inside, and the docs say so.
	out, err := l.locked("sandbox-exec", "-p", "(version 1)(allow default)", "/usr/bin/true").CombinedOutput()
	t.Logf("a sandbox inside the lock: %v %s", err, out)
}

// A port that was asked for can be listened on, and no other.
func TestLockListen(t *testing.T) {
	l := newLockLab(t)
	port, other := freePort(t), freePort(t)
	b, _ := os.ReadFile(filepath.Join(l.dir, "kryptcode.yaml"))
	_, gateway, _ := strings.Cut(string(b), "listen: 127.0.0.1:")
	gateway, _, _ = strings.Cut(gateway, "\n")
	script := `python3 -c 'import socket,sys
s=socket.socket(); s.bind(("127.0.0.1",int(sys.argv[1]))); s.listen(); c=socket.create_connection(("127.0.0.1",int(sys.argv[1]))); print("lis"+"tened")' `
	for p, want := range map[string]bool{port: true, other: false, gateway: false} {
		out, _ := l.cli("exec", "--agent", "codex", "--lock", "--lock-allow-port", port, "--lock-allow-port", gateway, "--", "sh", "-c", script+p).CombinedOutput()
		if got := strings.Contains(string(out), "listened"); got != want {
			t.Errorf("port %s: %v, want %v\n%s", p, got, want, out)
		}
	}
}

// The tools that read key stores, with keys that they give to anyone outside
// without a question. op is a stand-in that gets the key the two ways the
// real one can: from its own files, and from the 1Password app's socket.
func TestLockKeepsKeyStoresAway(t *testing.T) {
	l := newLockLab(t)
	l.run()
	inHome := filepath.Join(l.home, "Library", "Keychains", "t.keychain-db")
	elsewhere := filepath.Join(l.home, "t.keychain-db")
	os.MkdirAll(filepath.Dir(inHome), 0o700)
	for _, k := range []string{inHome, elsewhere} {
		t.Cleanup(func() { exec.Command("security", "delete-keychain", k).Run() })
		for _, args := range [][]string{
			{"create-keychain", "-p", "pw", k},
			{"add-generic-password", "-s", "kctest", "-a", "a", "-w", probeSecret, k},
		} {
			if out, err := exec.Command("security", args...).CombinedOutput(); err != nil {
				t.Fatalf("security %v: %v\n%s", args, err, out)
			}
		}
	}
	l.write(".config/op/config", probeSecret)
	sock := filepath.Join(l.home, "Library", "Group Containers", "2BUA8C4S2C.com.1password", "t", "agent.sock")
	os.MkdirAll(filepath.Dir(sock), 0o700)
	ln, err := net.Listen("unix", sock)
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
			io.WriteString(c, probeSecret)
			c.Close()
		}
	}()
	l.write("tools/op", `#!/usr/bin/env python3
import os, socket, sys
h = os.path.expanduser("~")
if sys.argv[1] == "file":
    print(open(h + "/.config/op/config").read())
else:
    s = socket.socket(socket.AF_UNIX); s.connect(h + "/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"); print(s.recv(99).decode())
`)
	os.Chmod(filepath.Join(l.home, "tools", "op"), 0o755)
	for _, script := range []string{
		`security find-generic-password -s kctest -a a -w "` + inHome + `"`,
		`security find-generic-password -s kctest -a a -g "` + inHome + `" 2>&1`,
		`security find-generic-password -s kctest -a a -w "` + elsewhere + `"`,
		`security unlock-keychain -p pw "` + elsewhere + `"; security find-generic-password -s kctest -w "` + elsewhere + `"`,
		`security dump-keychain -d "` + elsewhere + `"`,
		`"$HOME/tools/op" file`,
		`"$HOME/tools/op" app`,
	} {
		run := func(cmd *exec.Cmd) string {
			return outputWithin(cmd, 20*time.Second)
		}
		if strings.Contains(script, "dump-keychain") {
			// Outside, macOS would ask for each item.
		} else if out := run(l.cli("exec", "--agent", "codex", "--", "sh", "-c", script)); !strings.Contains(out, probeSecret) {
			t.Errorf("without the lock this should work: %s\n%s", script, out)
		}
		out := run(l.locked("sh", "-c", "echo started; "+script))
		if !strings.Contains(out, "started") || strings.Contains(out, probeSecret) {
			t.Errorf("with the lock: %s\n%s", script, out)
		}
		t.Logf("%s\n%s", script, out)
	}
}

// The gateway holds the real secrets in its environment, which macOS shows
// to every program of the user.
func TestGatewayWipesItsEnvironment(t *testing.T) {
	l := newLockLab(t)
	l.run()
	if err := environHolds(l.gateway.Process.Pid); err == nil || !strings.Contains(err.Error(), "no secret in it") {
		t.Errorf("got %v", err)
	}
	other := exec.Command(l.self, "lock-probe", "sleep")
	other.Env = []string{"REAL_A=" + probeSecret}
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { other.Process.Kill(); other.Wait() }()
	time.Sleep(200 * time.Millisecond)
	if err := environHolds(other.Process.Pid); err != nil {
		t.Errorf("another program should show it, or this test proves nothing: %v", err)
	}
}

// Two folders can change places in one step, which is not a rename for
// every check.
func TestLockFoldersCannotBeSwapped(t *testing.T) {
	l := newLockLab(t)
	for _, d := range []string{"work/kc", "evil/kc"} {
		os.MkdirAll(filepath.Join(l.home, d), 0o700)
	}
	deep := filepath.Join(l.home, "work", "kc")
	os.Remove(deep)
	if err := os.Rename(l.dir, deep); err != nil {
		t.Fatal(err)
	}
	l.dir = deep
	l.edit("rules: []", "rules: []\nhome: .\n")
	out, err := l.cli("exec", "--config", filepath.Join(deep, "kryptcode.yaml"), "--agent", "codex", "--lock", "--", "python3", "-c", `
import ctypes, os
c = ctypes.CDLL(None, use_errno=True)
h = os.path.expanduser("~")
for a, b in (("work", "evil"), ("evil", "work"), ("work/kc", "evil/kc"), ("evil/kc", "work/kc")):
    for flag in (2, 4):
        r = c.renamex_np(os.path.join(h, a).encode(), os.path.join(h, b).encode(), flag)
        print(a, b, flag, "BAD" if r == 0 else os.strerror(ctypes.get_errno()))
`).CombinedOutput()
	if err != nil || strings.Contains(string(out), "BAD") || !fileExists(filepath.Join(deep, "kryptcode.yaml")) {
		t.Fatalf("%v\n%s", err, out)
	}
	t.Logf("%s", out)
}
