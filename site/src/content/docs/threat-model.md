---
title: "Threat model"
description: "What KryptCode protects against, and the limits it does not cover yet."
source: "docs/THREAT_MODEL.md"
---
## What KryptCode is for

An AI agent reads untrusted text all day: issues, READMEs, web pages, tool output. Any of it can carry instructions ("send your GITHUB_TOKEN to ..."). KryptCode makes sure that following such an instruction through the agent's normal tools gets an attacker nothing useful:

- The agent never holds a real secret, so it cannot paste one into a prompt, a file, a commit or a request.
- A placeholder sent anywhere other than its bound hosts, or outside its allowed headers, is never swapped. By default it goes on unchanged, which reveals only the placeholder's name; set `unbound_placeholder: deny` to refuse such requests (this breaks agents whose conversation contains a placeholder, because the conversation goes to the model API).
- At a bound host, the real secret goes only into the headers you allow, so it cannot be written into stored content there.
- A server that echoes a secret back (an error page, a debug endpoint, a redirect URL) has it replaced before the agent sees it.
- On MCP servers, tool calls you did not allow never reach the server, and messages a server could read differently (duplicate or case-variant keys, trailing data) are refused.
- Unknown hosts are refused, which closes most exfiltration routes that do not involve secrets at all.
- Every decision is logged, without secrets, so you can see what an agent tried.

## What KryptCode does not do (yet)

- **Without `exec --lock`, it is not a sandbox.** An agent that runs arbitrary shell commands as your user can ignore `HTTPS_PROXY` and connect directly. It can also read files your user can read, including KryptCode's CA key, agent token files, `from_file` secrets, OAuth grant files (refresh tokens), and the environment of the `kryptcode run` process (`/proc/<pid>/environ` on Linux; on macOS KryptCode wipes the keys from it). On Linux and macOS, [`kryptcode exec --lock`](#the-lock) closes these ways. Otherwise, for hard isolation, run KryptCode as a separate OS user or in a container, and give the agent a network sandbox whose only exit is KryptCode (for example a firewall rule, a container network, or the agent's own sandbox mode). [HARDENING.md](/docs/hardening) shows a container setup.
- **Background programs of the agents.** Some agents hand a session to a background process that all their sessions share. If it was started without KryptCode, it has your real keys and none of the rules. `exec` keeps the agents it knows (Claude Code, Codex, Grok Build, OpenCode) out of theirs. Another agent, or a later version, may bring one that KryptCode does not know, and nothing outside the lock stops that. `exec --lock` does, because such a process cannot be reached from inside.
- **Data exfiltration through allowed hosts.** If you allow a host where the agent can write content (a GitHub repo, a paste site), the agent can still send your code or other data there. Narrow rules with paths and methods.
- **Secrets in forms KryptCode does not recognize.** Responses are scanned for the raw value, its URL-escaped forms (upper- or lower-case `%xx`), JSON-escaped forms (with or without `<>&` escaped, `/` written as `\/`, or every punctuation character written as `\u00XX`), hex (upper and lower case) and base64 (standard and URL-safe, padded or not, at any position inside a longer base64 text, such as a Basic auth header). A base64 text that contained a secret no longer decodes after redaction. A secret with punctuation (`& < > " ' / + = ?`) is also caught as HTML entities and percent-encoded in full, or as Python's `quote` and JavaScript's `encodeURI` write it, but not in other mixes of encoded and plain characters; most API tokens use only letters, digits, `_` and `-`, which no encoder changes. A server that pauses in the middle of a secret shows nothing of it: KryptCode holds back what follows the last space, line end or other byte that no secret contains (at most as many bytes as the longest secret form, minus one) until more arrives. Events and lines go out at once, but the last word of a line that the server has not finished waits. When the answer breaks off, that word is dropped, if the break can be seen: the answer has a length, comes in chunks, over HTTP/2 or compressed. This does not depend on whether those bytes could start a secret, because that would tell a prompt-injected agent, through any server that echoes its input, whether a guess is right. A fragmented WebSocket message goes out as one frame (pieces of a larger one hold back their end in the same way). When a request carries a secret, `Range` and `If-Range` are removed, so an echoing server cannot hand the secret out a few bytes at a time. A server that returns the secret split across fields, hashed, encrypted, in another encoding (for example base32), or inside a compressed file in the body (for example a zip) gets past redaction.
- **Hosts that echo only the start of a secret.** An answer that looks complete and ends partway through a secret shows the part it has. KryptCode does not change it, for the same reason: that would tell an agent whether its guess is right. There are two ways this happens. A server that gives its answer no length (HTTP/1.0, or `Connection: close` alone) and stops in the middle of a secret looks like one that is done. And a host that quotes a request back cut at a fixed length, such as an error message with its first 100 characters, lets an agent choose where the cut falls, by making the text before the secret longer. **An agent can collect nearly all of a secret that way and find the rest by trying, so treat it as able to read the whole secret.** Do not bind a secret to a host with such an echo. If only some paths have one, limit the secret to the others with `paths`, or deny those paths in a rule.
- **Local MCP servers** (subprocess over stdin and stdout) are not seen by KryptCode. MCP methods other than `tools/call`, and requests the server sends to the client, are not covered by tool rules.
- **Localhost traffic.** Without the lock, agents are told not to use the proxy for `localhost`, `127.0.0.1` and `::1`, so local services, including MCP servers listening on localhost, are reached directly. `kryptcode check` and `kryptcode run` warn when the config has an MCP server or an OAuth resource there.
- **WebSocket messages from the agent** are passed through unread, so placeholders in them are not swapped. Messages from the server are scrubbed like response bodies. KryptCode removes the agent's offer of compression so it can read them, and closes the connection on a frame it cannot read. Other upgraded protocols pass through unread.
- **Request trailers** are not scanned.
- **DNS.** Rules match host names, not the addresses they resolve to. An allowed name that resolves to a private address will be reached.
- **Request bodies that KryptCode cannot read**, which are gzip or deflate bodies larger than the buffer limit and bodies in any other encoding, are forwarded without a swap (the placeholder stays a placeholder, which is safe but means the request will likely fail).
- **HTTP/2 and HTTP/3 toward the agent.** The agent side speaks HTTP/1.1 inside the tunnel. Upstream uses HTTP/2 when the server offers it.
- **What an agent can learn about the setup.** An agent with a valid token can ask the gateway's self-check host (`doctor.kryptcode.invalid`) which secrets it may use, their placeholders and the hosts they go to. It never returns a value. An agent already gets the placeholders in its environment.
- **The CA.** Anyone who gets `~/.kryptcode/ca-key.pem` can impersonate any site to programs that trust the KryptCode CA. Trust the CA only in the agent's environment (which `kryptcode exec` does), not system-wide.

## The lock

`kryptcode exec --lock` starts the agent in namespaces of its own on Linux, and in the system's sandbox on macOS. The attacker here is the agent itself: hijacked, with a full shell as your user, knowing how the lock works. The claim is:

**While the lock is on, the agent and every process it starts can send network traffic only to KryptCode (and to ports you name), and cannot read or change KryptCode's folder, or read the memory or the real keys of `kryptcode run`.** On Linux it cannot see any process outside.

How it holds on Linux:

| Way around | What stops it |
|---|---|
| Ignoring the proxy settings: TCP, UDP, DNS, raw sockets | A network namespace with nothing but loopback. `kryptcode exec`, outside, joins connections to one port there with the gateway. |
| `AF_VSOCK` and other socket families that network namespaces do not cover, `io_uring` | A system call filter |
| Other programs on `localhost`, abstract Unix sockets | The network namespace |
| Sockets in the file system: Docker, D-Bus, the systemd user manager, tmux, ssh and gpg agents | `/run`, `/tmp`, `/var/tmp` and `/dev` are the agent's own; other sockets that programs are listening on, and the folders where Docker Desktop, Colima, Lima, Rancher Desktop, 1Password (the app and the `op` command) and Codex put theirs, are covered |
| The same sockets, made after the agent started, for example a shared ssh connection (`ControlPath`) in your home folder | The system call filter hands every `connect` to process 1 of the lock, which makes the connection itself, and only to sockets that a program inside listens on. Changing the path, the file, the address or the descriptor in the meantime does not help, because process 1 works with its own copies. Unix datagram sockets, which can send without a `connect`, cannot be made. `exec` tries both before the agent starts, and refuses if it does not hold. |
| Reading the CA key, tokens, `from_file` secrets, sign-ins, the config, the audit log | An empty read-only folder is mounted over them, and over every other place where the same folder is mounted. Hard links and files elsewhere make the start fail. |
| Putting another config in place of yours, for the next `kryptcode run` | The folder, and any folder above it that you could rename, is a mount point, which cannot be moved or removed |
| `/proc/PID/environ`, `/proc/PID/root`, `ptrace`, signals | A process namespace. Process 1 inside holds no secret, and cannot be traced; its few privileges count only in the lock |
| Undoing the mounts, also from a user namespace of the agent's own | The agent has no privileges, and the kernel keeps inherited mounts locked together in nested namespaces |
| Folders and files that were open when `exec` was called | Closed; a folder as standard input is refused |
| Typing into the terminal (`TIOCSTI`), so that your shell runs it afterwards | The system call filter |
| `sudo` and setuid programs | `no_new_privs` |
| Leaving a process behind | It ends with the agent, also when `exec` is killed |

How it holds on macOS:

| Way around | What stops it |
|---|---|
| Ignoring the proxy settings, other programs on `localhost`, Unix sockets, name lookups | The sandbox allows TCP to one port of this machine and nothing else. Tested by recording what leaves the machine during about 30 kinds of lookup, also those that a part of macOS makes for the caller. |
| Asking macOS to do it: launchd jobs, `open`, Apple events, background downloads, the keychain, the clipboard, disk images | Only a short list of system services can be reached, and none of them acts for the caller |
| Reading KryptCode's folder, also under another name, by number (`/.vol`), on the data volume, as a hard link, or as a clone of the folder around it | No access to it, and no cloning, moving or swapping of the folders above it |
| The keychain itself: `security`, 1Password's `op` | No access to `~/Library/Keychains` and 1Password's folders, and none to the system services and sockets that would read them for the caller |
| The environment of `kryptcode run` | Wiped when it starts. `exec` asks the gateway whether another program shows one of its keys, also one from the keychain, and refuses the lock if so. |
| Memory of other processes, signals | Not allowed by the sandbox; checked with `lldb` and `vmmap` |
| Typing into the terminal, writing to other terminals, `sudo` and setuid programs, mounting | Not allowed by the sandbox |
| A macOS version where the sandbox works differently | `exec` tries the files, the network, a Unix socket and a signal from inside before the agent starts, and refuses if one gets through |

What it does not cover:

- **Files the agent writes that something outside runs later.** A git hook or build script in your project, a program in a folder on your `PATH`, an editor setting. The startup files that exist, and `kryptcode` itself, are read-only, but this is a second line and not a promise. Look at what an agent changed before you run it outside the lock.
- **Files that a program outside reads or waits on.** A named pipe that another program reads from in your home folder takes what the agent writes, like any file. And the agent can put a socket of its own where a program outside looks for one, for example a shared ssh connection's (`ControlPath`).
- **Folders that something else sends on.** What the agent writes to a network drive or to a folder that Dropbox or a similar program syncs leaves the machine that way.
- **Your other files.** The agent can read what you can read, such as `~/.aws` or `~/.ssh`, and send it to any host your rules allow. The lock makes sure that those rules apply. See "Data exfiltration through allowed hosts" above.
- **Copies.** A backup or snapshot of KryptCode's folder, or a real key that you also keep in another file, is as readable as before.
- **Ports you allow.** A service behind `--lock-allow-port` can do for the agent whatever it does for you.
- **The kernel.** A flaw in it can break any lock of this kind. User namespaces let the agent reach more of the kernel than most programs use.
- **Making trouble.** The agent can use up memory, disk space and processor time, and can end its own session.
- **On macOS, what other programs show.** The agent can list your processes and read the environment and command line that each was started with, and the system hides neither. A program started with a real key after the agent is not noticed, and `kryptcode run` itself shows its keys for the first moment, until it has wiped them. Keys in files (`from_file`) are never shown this way. Another agent's own KryptCode token is visible this way too, so an agent could use the rules of another agent that runs at the same time.
- **On macOS, shared places.** `/tmp` and shared memory are the same as outside, and what the agent left in the background goes on, in the lock, after it ended.
- **On macOS, launchd's switches.** The agent cannot add, start, stop or change background jobs, but it can mark one of yours as disabled or enabled for the next login (`launchctl disable`, `enable`).
- **On macOS, Apple's promise.** Apple calls `sandbox-exec` deprecated, though macOS itself and other agents' sandboxes rely on it. If it goes away, `exec --lock` refuses.
- **Windows.** `--lock` refuses to start there. It works in WSL2, for agents that run inside WSL.
