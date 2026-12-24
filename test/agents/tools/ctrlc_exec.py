"""Ctrl-C forwarding by `kryptcode exec`: run exec in a new pseudo-terminal (as a shell would, exec and its
child in the foreground process group), type Ctrl-C, and report what the child did.
Usage: python3 -I ctrlc_exec.py KRYPTCODE CONFIG AGENT MODE
  MODE: trap | plain | python | sigterm-exec | sigterm-trap | sighup-trap | node | cmd
(cmd: the child is $CHILD_CMD, extra env for exec as JSON in $CHILD_ENV, Ctrl-C after $CTRLC_AFTER s)
Run 3: $SEND = ctrlc (default; typed into the terminal) | term | hup (sent to the kryptcode exec pid only);
sigterm-* / sighup-* modes set it themselves.
Prints the child's SigIgn mask for SIGINT, what the child printed, exit codes and timings."""
import os, pty, sys, time, signal, subprocess, select
kc, cfg, agent, mode = sys.argv[1:5]
PROBE = "python3 -c 'import signal; print(\"SIGIGN_INT\", signal.getsignal(signal.SIGINT) == signal.SIG_IGN)'; "  # where /proc is missing (macOS), a child process reports the inherited SIGINT state
child = {
  "trap": "trap 'echo CHILD_GOT_INT; exit 9' INT; echo CHILD_READY $$; sleep 30 & wait; echo CHILD_NOT_INTERRUPTED",
  "plain": "echo CHILD_READY $$; exec sleep 30",
  "sigterm-exec": "echo CHILD_READY $$; exec sleep 30",
  "python": "echo CHILD_READY $$; exec python3 -c \"import time,sys\ntry: time.sleep(30)\nexcept KeyboardInterrupt: print('PY_GOT_INT', flush=True); sys.exit(3)\nprint('PY_NOT_INTERRUPTED')\"",
  "sigterm-trap": "trap 'echo CHILD_GOT_TERM; kill $!; exit 7' TERM; echo CHILD_READY $$; sleep 30 & wait; echo CHILD_NOT_SIGNALLED",
  "sighup-trap": "trap 'echo CHILD_GOT_HUP; kill $!; exit 8' HUP; echo CHILD_READY $$; sleep 30 & wait; echo CHILD_NOT_SIGNALLED",
  "node": "echo CHILD_READY $$; exec node -e \"process.on('SIGINT',()=>{console.log('NODE_GOT_INT');process.exit(5)});setTimeout(()=>{console.log('NODE_NOT_INTERRUPTED')},30000)\"",
  "cmd": "echo CHILD_READY $$; exec " + os.environ.get("CHILD_CMD", "true"),
}[mode]
if not os.path.exists("/proc"):
    child = PROBE + child
import json
env = {"PATH": os.environ.get("LAB_PATH", os.environ["PATH"]), "HOME": os.environ.get("LAB_HOME", os.environ.get("HOME", "")), "TERM": "dumb"}
env.update(json.loads(os.environ.get("CHILD_ENV", "{}")))
pid, fd = pty.fork()
if pid == 0:
    for sg in (signal.SIGINT, signal.SIGQUIT, signal.SIGHUP):  # as a user's terminal shell would leave them
        signal.signal(sg, signal.SIG_DFL)
    lock = ["--lock"] if os.environ.get("LAB_LOCK") else []
    os.execve(kc, [kc, "exec", "--agent", agent, "--config", cfg, *lock, "--", "bash", "-c", child], env)
buf = b""; t0 = time.time(); cpid = None
def read(t):
    global buf
    end = time.time() + t
    while time.time() < end:
        r, _, _ = select.select([fd], [], [], 0.1)
        if r:
            try: d = os.read(fd, 4096)
            except OSError: return False
            if not d: return False
            buf += d
    return True
def outside(inner):
    """The child printed its number inside the lock; find the one it has out here."""
    for d in os.listdir("/proc"):
        try:
            ns = [l for l in open("/proc/%s/status" % d) if l.startswith("NSpid")][0].split()[1:]
        except (OSError, IndexError):
            continue
        if len(ns) == 2 and int(ns[1]) == inner:
            return int(ns[0])
    raise ValueError("child not found outside the lock")
while b"CHILD_READY" not in buf and time.time() - t0 < 10:
    read(0.2)
try:
    cpid = int(buf.split(b"CHILD_READY ")[1].split()[0])
    if os.environ.get("LAB_LOCK") and os.path.exists("/proc"):  # on macOS the numbers are the same inside
        cpid = outside(cpid)
    if os.path.exists("/proc/%d/status" % cpid):
        st = open("/proc/%d/status" % cpid).read()
        ign = int([l for l in st.splitlines() if l.startswith("SigIgn")][0].split()[1], 16)
    else:  # no /proc (macOS): the probe line the child printed before CHILD_READY
        ign = (1 << (signal.SIGINT - 1)) if b"SIGIGN_INT True" in buf else 0
        if b"SIGIGN_INT" not in buf:
            raise ValueError("no SIGIGN_INT line")
    print("child pid %d SigIgn has SIGINT: %s" % (cpid, bool(ign & (1 << (signal.SIGINT - 1)))))
except Exception as e:
    print("could not read child:", e)
read(float(os.environ.get("CTRLC_AFTER", "0.5")))
t1 = time.time()
send = {"sigterm-exec": "term", "sigterm-trap": "term", "sighup-trap": "hup"}.get(mode, os.environ.get("SEND", "ctrlc"))
if send == "term":
    os.kill(pid, signal.SIGTERM); print("sent SIGTERM to kryptcode exec pid", pid)
elif send == "hup":
    os.kill(pid, signal.SIGHUP); print("sent SIGHUP to kryptcode exec pid", pid)
else:
    try:
        os.write(fd, b"\x03"); print("typed Ctrl-C")
    except OSError as e:
        print("could not type Ctrl-C (terminal closed: exec already gone?):", e)
wp, status = 0, 0
end = time.time() + float(os.environ.get("WAIT_AFTER", "4"))
while time.time() < end:
    if not read(0.1):
        time.sleep(0.05)  # terminal closed
    wp, status = os.waitpid(pid, os.WNOHANG)
    if wp:
        read(0.2)  # last output
        break
print("exec exited:", bool(wp), "status:", (os.waitstatus_to_exitcode(status) if wp else None), "after %.1fs" % (time.time() - t1))
def running(p):
    if os.path.exists("/proc"):
        return os.path.exists("/proc/%d" % p) and open("/proc/%d/stat" % p).read().split()[2] != "Z"
    st = subprocess.run(["ps", "-o", "stat=", "-p", str(p)], capture_output=True, text=True).stdout.strip()
    return bool(st) and not st.startswith("Z")
alive = cpid and running(cpid)
print("child still running:", bool(alive))
print("output:", buf.decode("utf-8", "replace").replace("\r", "").strip().replace("\n", " | "))
if alive:
    os.kill(cpid, signal.SIGKILL); print("killed leftover child", cpid)
if not wp:
    os.kill(pid, signal.SIGKILL); os.waitpid(pid, 0); print("killed leftover exec", pid)
