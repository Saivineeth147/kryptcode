"""Run an agent's full-screen interface in a pseudo terminal and print what it showed, as plain text.

Usage: python3 -I tui.py UNTIL TYPE CMD...
Waits for the regular expression UNTIL (spaces in it match any spacing) for up to 30 s, typing TYPE and
Enter after the screen has been quiet for 2 s (TYPE may be empty; "a|b" types a, then b the same way), or
until the screen stays quiet for 7 s after the last of them. Then it ends the program and all it started.
"""
import os, re, signal, subprocess, sys, threading, time

until = re.compile(sys.argv[1].replace(" ", r"\s*"))
texts, argv = [t for t in sys.argv[2].split("|") if t], sys.argv[3:]
ANSI = re.compile(rb"\x1b\[[0-9;?<>=]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)|\x1b[()][A-Z0-9]|\x1b[=>78cDEHM]")
buf, last = bytearray(), time.time()

if os.name == "nt":
    from winpty import PtyProcess
    p = PtyProcess.spawn(argv, dimensions=(50, 300))
    read, write = lambda: p.read(65536).encode(), lambda b: p.write(b.decode())
    gone = lambda: not p.isalive()
    def end():
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(p.pid)], capture_output=True)
else:
    import fcntl, pty, struct, termios
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 300, 0, 0))
    p = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, start_new_session=True)
    os.close(slave)
    read, write = lambda: os.read(master, 65536), lambda b: os.write(master, b)
    gone = lambda: p.poll() is not None
    def end():
        kids = {}
        for line in subprocess.run(["ps", "-axo", "pid=,ppid=,command="], capture_output=True, text=True).stdout.splitlines():
            pid, ppid, cmd = line.split(None, 2)
            if "app-server" in cmd:
                continue  # Codex's background server outlives the interface, as it would for a user
            pid, ppid = int(pid), int(ppid)
            kids.setdefault(ppid, []).append(pid)
        todo = [p.pid]
        for pid in todo:
            todo += kids.get(pid, [])
        for pid in todo:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass

def pump():
    global last
    while True:
        try:
            d = read()
        except Exception:
            return
        if not d:
            return
        # answer the terminal questions a program may wait for
        if b"\x1b[6n" in d:
            write(b"\x1b[1;1R")
        if b"\x1b[c" in d or b"\x1b[0c" in d:
            write(b"\x1b[?62c")
        buf.extend(d)
        last = time.time()

def shown():
    return re.sub(r"[^\S\n]+", " ", ANSI.sub(b" ", bytes(buf)).decode("utf-8", "replace").replace("\r", "\n"))

threading.Thread(target=pump, daemon=True).start()
start, typed = time.time(), bool(texts)
again = typed
seen = {}
while time.time() - start < float(os.environ.get("TUI_MAX", 30)) and not gone() and not until.search(shown()) and (texts or not typed or time.time() - last < 7):
    if texts and buf and time.time() - last > 2:
        write(texts.pop(0).encode())
        time.sleep(0.5)
        write(b"\r")
        last = time.time()
    elif again and not texts and time.time() - last > 3:
        write(b"\r")  # some interfaces take an Enter that quickly follows typing for part of a paste
        again = False
    for w in ("failed, ignored", "Worked for", "hello"):
        if w not in seen and re.search(w.replace(" ", r"\s*"), shown()):
            seen[w] = round(time.time() - start, 1)
    time.sleep(0.2)
time.sleep(0.3)
end()
sys.stdout.reconfigure(encoding="utf-8")  # Windows would use a code page without box characters
print("\n".join(l for l in shown().splitlines() if l.strip()))
if os.environ.get("TUI_TIMES"):
    for w in ("failed, ignored", "Worked for"):
        if w not in seen and re.search(w.replace(" ", r"\s*"), shown()):
            seen[w] = "at the end"
    open(os.environ["TUI_TIMES"], "a").write("%s after %.1fs: %s\n" % (sys.argv[1][:12], time.time() - start, seen))
