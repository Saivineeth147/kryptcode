"""Prints the newest sealed state that each machine of a `watch` run saved."""
import base64, pathlib
newest = {}
for d in sorted(pathlib.Path("got").iterdir()):
    newest[d.name.rsplit("-", 1)[0]] = d
for name, d in newest.items():
    print("PART " + d.name)
    print("KEY " + base64.b64encode((d / "key").read_bytes()).decode())
    data = base64.b64encode((d / "out").read_bytes()).decode()
    for i in range(0, len(data), 4000):
        print("OUT " + data[i:i + 4000])
