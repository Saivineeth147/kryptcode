"""Like bundle.py, but the steps run in the background and `seal` writes what they printed so far, sealed, to watch/."""
import base64, io, json, os, pathlib, subprocess, sys, tarfile, tempfile

here = pathlib.Path("watch-dir.txt")
if sys.argv[1] == "start":
    event = json.load(open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8"))
    work = pathlib.Path(tempfile.mkdtemp(prefix="b"))
    with tarfile.open(fileobj=io.BytesIO(base64.b64decode(event["inputs"]["bundle"])), mode="r:xz") as t:
        t.extractall(work, filter="data")
    here.write_text(str(work))
    with open(work / "out.txt", "wb") as f:
        subprocess.Popen(["bash", str(work / "run.sh")], stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT,
                         env=dict(os.environ, B=str(work)), start_new_session=True)
else:
    work, to = pathlib.Path(here.read_text()), pathlib.Path("watch")
    to.mkdir(exist_ok=True)
    (work / "key").write_text(os.urandom(32).hex())
    (work / "now.txt").write_bytes((work / "out.txt").read_bytes()[-400_000:])
    subprocess.run(["openssl", "enc", "-aes-256-cbc", "-pbkdf2", "-in", str(work / "now.txt"), "-out", str(to / "out"), "-pass", "file:" + str(work / "key")], check=True)
    subprocess.run(["openssl", "pkeyutl", "-encrypt", "-pubin", "-inkey", str(work / "pub.pem"), "-pkeyopt", "rsa_padding_mode:oaep", "-in", str(work / "key"), "-out", str(to / "key")], check=True)
