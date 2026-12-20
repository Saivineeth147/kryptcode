# Demo

![KryptCode demo](kryptcode-demo.svg)

The recorded demo runs against a small local test API (`demo-api.py`) with a made-up key, `sk-demo-NOT-A-REAL-KEY-0000`. In about 35 seconds it shows:

1. the agent holds only the placeholder `kcp_demo`,
2. the API receives the real key (right pane) and echoes it back, and KryptCode scrubs the echo before the agent sees it,
3. sending the key to another host is refused,
4. a `DELETE` waits for a yes in the KryptCode pane,
5. the audit log records each decision, with no key in it.

| File | What it is |
|---|---|
| `kryptcode-demo.cast` | The recording ([asciinema](https://asciinema.org) format). |
| `kryptcode-demo.svg` | The same recording as an animated SVG. |
| `kryptcode-demo-still.svg` | Its last frame, as a still image. |
| `record.sh` | Records it again: sets up the test API, a three-pane tmux session and asciinema. Linux, as root (it edits `/etc/hosts` and uses port 443). |
| `scene.sh`, `demo-api.py`, `demo.yaml` | The agent's commands, the test API and the KryptCode config it uses. |
| `demo.sh` | The same idea against the real GitHub API, for recording with your own token. |

To make the SVGs from a new recording:

```sh
npx svg-term-cli --in kryptcode-demo.cast --out kryptcode-demo.svg --window --no-cursor --padding 18
```
