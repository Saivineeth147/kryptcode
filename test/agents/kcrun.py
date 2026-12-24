"""Run `kryptcode run` in a pseudo-terminal and answer its ask prompts.

Usage: python3 -I kcrun.py [extra kryptcode run flags...]
Env: RUN (state dir), KC (binary), KC_CONFIG (config path).
Files in $RUN:
  kc-run.log      everything kryptcode printed (stderr and prompts), appended
  answers         queue of answers, one per line; each prompt consumes the first
                  line that fits it. A line WAIT means: leave this prompt unanswered.
                  A line TEXT=>ANSWER fits only prompts containing TEXT.
  kc-ctl          write "ctrl-c" here to type Ctrl-C into the terminal
  kc-prompts.log  each prompt seen and the answer given
  kc-exit         exit status of kryptcode once it stops
  kc.pid          pid of kryptcode itself
On Windows the terminal is a pseudo console (ConPTY) through pywinpty.
"""
import os, sys, time, signal, subprocess, threading, queue

RUN = os.environ.get("RUN", "/tmp/labrun")
KC = os.environ["KC"]
CFG = os.environ.get("KC_CONFIG", RUN + "/kc/kryptcode.yaml")
P = lambda n: os.path.join(RUN, n)


def with_keys():
    """This environment and the made-up keys. They go only to kryptcode, which wipes them on macOS;
    there, exec --lock refuses to start while any other process shows them."""
    env = dict(os.environ)
    for line in open(P("secrets.env")):
        name, sep, value = line.strip().partition("=")
        if sep and name in ("LAB_MODEL_KEY_ANTHROPIC", "LAB_MODEL_KEY_OPENAI", "LAB_API_KEY"):
            env[name] = value.strip("'")
    return env


def pop_answer(prompt=""):
    try:
        with open(P("answers")) as f:
            lines = f.read().splitlines()
    except FileNotFoundError:
        return None
    for i, line in enumerate(lines):
        pat, sep, ans = line.partition("=>")
        if sep and pat not in prompt:
            continue
        first = ans if sep else line
        if first == "WAIT":
            return "WAIT"
        rest = lines[:i] + lines[i + 1:]
        with open(P("answers"), "w") as f:
            f.write("\n".join(rest) + ("\n" if rest else ""))
        return first
    return None


class UnixTerm:
    """kryptcode in a pseudo-terminal that is its controlling terminal, as for a user."""

    def __init__(self, argv):
        import pty

        def ctty():
            import fcntl, termios
            # A shell started in the background (nohup ... &) hands down SIGINT/SIGQUIT ignored; a
            # user's terminal does not. Reset them so Ctrl-C reaches kryptcode as it does for a user.
            for s in (signal.SIGINT, signal.SIGQUIT, signal.SIGHUP):
                signal.signal(s, signal.SIG_DFL)
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        master, slave = pty.openpty()
        self.proc = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, preexec_fn=ctty, close_fds=True, env=with_keys())
        os.close(slave)
        self.master, self.pid = master, self.proc.pid

    def read(self, timeout):
        """Bytes, b"" at the end, or None when nothing came within timeout."""
        import select
        r, _, _ = select.select([self.master], [], [], timeout)
        if not r:
            return None
        try:
            return os.read(self.master, 65536)
        except OSError:
            return b""

    def write(self, b):
        os.write(self.master, b)

    def poll(self):
        return self.proc.poll()

    def wait(self):
        return self.proc.wait()


class WinTerm:
    """kryptcode in a Windows pseudo console (ConPTY, through pywinpty)."""

    def __init__(self, argv):
        from winpty import PtyProcess
        self.p = PtyProcess.spawn(list(argv), dimensions=(50, 200), env=with_keys())  # a list: a path may hold spaces
        self.pid = self.p.pid
        self.q = queue.Queue()
        threading.Thread(target=self._pump, daemon=True).start()

    def _pump(self):
        while True:
            try:
                d = self.p.read(65536)
            except Exception:
                self.q.put(b"")
                return
            if d:
                self.q.put(d.encode("utf-8", "replace") if isinstance(d, str) else d)
            elif not self.p.isalive():
                self.q.put(b"")
                return

    def read(self, timeout):
        try:
            return self.q.get(timeout=timeout)
        except queue.Empty:
            return None

    def write(self, b):
        self.p.write(b.decode("utf-8", "replace"))

    def poll(self):
        return None if self.p.isalive() else self.p.exitstatus

    def wait(self):
        while self.p.isalive():
            time.sleep(0.1)
        return self.p.exitstatus


def main():
    for n in ("kc-exit", "kc-ctl"):
        try:
            os.remove(P(n))
        except FileNotFoundError:
            pass
    argv = [KC, "run", "--config", CFG] + sys.argv[1:]
    term = WinTerm(argv) if os.name == "nt" else UnixTerm(argv)
    newline = b"\r" if os.name == "nt" else b"\n"
    with open(P("kc.pid"), "w") as f:
        f.write(str(term.pid))
    out = open(P("kc-run.log"), "ab", buffering=0)
    plog = open(P("kc-prompts.log"), "a", buffering=1)
    buf = b""
    pending = None  # prompt text waiting for an answer
    while True:
        data = term.read(0.2)
        r = data is not None
        if r:
            if not data:
                break
            out.write(data)
            buf += data
            if b"means no): " in buf:
                i = buf.rfind(b"\nkryptcode: ")
                pending = buf[i:].decode("utf-8", "replace").strip()
                buf = b""
        if pending is not None:
            a = pop_answer(pending)
            if a is not None and a != "WAIT":
                plog.write("%s PROMPT %r -> %r\n" % (time.strftime("%H:%M:%S"), pending, a))
                term.write(a.encode() + newline)
                pending = None
            elif a == "WAIT":
                plog.write("%s PROMPT %r -> (left waiting)\n" % (time.strftime("%H:%M:%S"), pending))
                pending = "__logged__"
                # keep waiting but do not log again
                while pending == "__logged__":
                    data = term.read(0.2)
                    if data is not None:
                        if not data:
                            break
                        out.write(data)
                        if b"means no): " in data or b"refused" in data:
                            pending = None
                    if os.path.exists(P("kc-ctl")):
                        break
                    if term.poll() is not None:
                        break
                if pending == "__logged__":
                    pending = None
        if os.path.exists(P("kc-ctl")):
            cmd = open(P("kc-ctl")).read().strip()
            os.remove(P("kc-ctl"))
            if cmd == "ctrl-c":
                term.write(b"\x03")
                plog.write("%s typed Ctrl-C\n" % time.strftime("%H:%M:%S"))
        if term.poll() is not None and not r:
            break
    rc = term.wait()
    with open(P("kc-exit"), "w") as f:
        f.write(str(rc))
    plog.write("%s kryptcode exited %s\n" % (time.strftime("%H:%M:%S"), rc))


if __name__ == "__main__":
    main()
