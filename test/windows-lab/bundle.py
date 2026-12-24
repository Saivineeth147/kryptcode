"""Runs the steps given when the workflow was started and prints their output sealed.

The bundle is base64 of a tar.xz with run.sh and its files, and pub.pem, the key to seal the output with.
"""
import base64, io, json, os, pathlib, subprocess, sys, tarfile, tempfile

event = json.load(open(sys.argv[1], encoding="utf-8"))
work = pathlib.Path(tempfile.mkdtemp(prefix="b"))
with tarfile.open(fileobj=io.BytesIO(base64.b64decode(event["inputs"]["bundle"])), mode="r:xz") as t:
    t.extractall(work, filter="data")
env = dict(os.environ, B=work.as_posix(), PYTHONUTF8="1")
bash = r"C:\Program Files\Git\bin\bash.exe" if os.name == "nt" else "bash"
out = work / "out.txt"
with open(out, "wb") as f:
    rc = subprocess.run([bash, (work / "run.sh").as_posix()], stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT, env=env).returncode
key = os.urandom(32).hex()
(work / "key").write_text(key)
subprocess.run(["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-in", str(out), "-out", str(work / "out.enc"), "-pass", "file:" + str(work / "key")], check=True)
subprocess.run(["openssl", "pkeyutl", "-encrypt", "-pubin", "-inkey", str(work / "pub.pem"), "-pkeyopt", "rsa_padding_mode:oaep", "-in", str(work / "key"), "-out", str(work / "key.enc")], check=True)
print("KEY " + base64.b64encode((work / "key.enc").read_bytes()).decode())
data = base64.b64encode((work / "out.enc").read_bytes()).decode()
for i in range(0, len(data), 4000):
    print("OUT " + data[i:i + 4000])
sys.exit(1 if rc else 0)
