# Demo

`demo.sh` is the terminal demo for the README and launch posts. It shows, in about 30 seconds:

1. the agent sees only `kcp_github`,
2. the agent still uses the GitHub API, because KryptCode swaps the real token in,
3. sending the token to another host is refused,
4. the audit log records both, with no secret in it.

## Record it

You need a GitHub token, `curl`, `jq`, and a recorder such as [asciinema](https://asciinema.org).

```sh
kryptcode init                          # if you have not already
GITHUB_TOKEN=ghp_... kryptcode run      # terminal 1

# terminal 2, about 100 x 26 characters
asciinema rec --cols 100 --rows 26 -c docs/demo/demo.sh kryptcode-demo.cast
```

`FAST=1 docs/demo/demo.sh` runs it without the typing effect, to check it first. The second step prints your GitHub login, so record with an account you are happy to show.

To turn the recording into an SVG or GIF for the README, use a converter such as `svg-term` or `agg`.
