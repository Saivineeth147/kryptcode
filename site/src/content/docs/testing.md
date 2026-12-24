---
title: "Testing"
description: "How KryptCode is tested: real clients, fake servers, and a check that no secret reaches a log."
source: "docs/TESTING.md"
---
```sh
make tools            # once: installs the pinned tools that make check needs into ./bin
make check            # format, vet, lint, staticcheck, dead code, vulnerabilities, race tests, 30 s of each fuzz target
make fuzz FUZZTIME=60s  # every fuzz target for longer
```

`make test` keeps what the tests print in `bin/test-*.log`. The agent checks in `test/agents` keep what a failed check saw in `$RUN/failed`.

Tests pass on Go 1.27.5 (the minimum in go.mod, which has no known standard-library vulnerabilities as of December 2026) and on the current Go release. Builds and test binaries are also checked for Windows and macOS.

The proxy tests start KryptCode, two fake upstream servers (TLS and plain) with their own CA, and a normal Go HTTP client that uses KryptCode as its proxy. After every test, the harness checks that no secret, raw or URL- or JSON-escaped, appears in the audit log or the error log.

## What is covered

| Area | Tests |
|---|---|
| Swap in headers, Basic auth, query (escaped), path (escaped), fixed-length body, chunked body, gzip body | `TestHeaderSwapAndEchoRedacted`, `TestBasicAuthPlaceholder`, `TestQueryAndPathSwapAreEscaped`, `TestBodySwapFixedAndChunked`, `TestCompressedRequestBodies` |
| Unreadable request encoding (br) passes unchanged and is noted | `TestCompressedRequestBodies` |
| Default secrets swap only in auth headers; body, query, path and other headers refused, also mid-stream | `TestDefaultSecretOnlyInAuthHeaders` |
| Placeholder to an allowed but unbound host refused (header, query, body, 3 MB streamed body); per-agent secrets | `TestPlaceholderToOtherHostIsRefused`, `TestPlaceholderInLargeStreamedBodyToOtherHost` |
| Echoed secrets removed: response headers, JSON-escaped body, gzip body, server-sent events split across flushes, trailers, redirect `Location` | `TestResponseRedactionForms`, `TestResponseTrailersRedacted`, `TestRedirectsAreNotFollowedByKryptCode` |
| Unreadable response encoding fails closed only when a secret was sent | `TestUnreadableResponseEncodingFailsClosedOnlyWithSecrets` |
| Redirects not followed; followed redirect to a non-bound host refused; redirect to a non-allowed host refused before dialing | `TestRedirectsAreNotFollowedByKryptCode` |
| Denied host never dialed; denied path, method; `..`, `//`, `%2F`, `%2e` paths; `ask` without approver | `TestDeniedHostsPathsMethods` |
| IPv6 literal tunnel, odd host casing, wildcard subdomain binding | `TestIPv6AndHostCasing` |
| SNI for another host refused; `Host` header for another host refused; client without the CA fails and is logged | `TestTunnelIdentityChecks` |
| Wrong token, unknown agent, no credentials | `TestAgentAuth` |
| Secret over plain HTTP refused | `TestPlainHTTPGetsNoSecrets` |
| Loop to KryptCode's own port; health check | `TestLoopAndHealth` |
| 8 MB upload with placeholders at read boundaries; 13 MB streamed response with the secret split across writes | `TestHugeBodies` |
| 64 concurrent requests under the race detector | `TestConcurrentAgents` |
| Upstream failure logged as an upstream error, not a KryptCode denial | `TestUpstreamFailureIsNotAKryptCodeDenial` |
| Streaming replacer equals one-shot replace for any chunking (20,000 random cases and a fuzz target) | `internal/secrets` |
| A server that pauses in the middle of a secret, or whose answer is seen to break off there, shows nothing of it: every encoded form of five kinds of secret, at every byte, and through the gateway in chunked, sized, event-stream and gzip answers, in HTTP/1.1 and HTTP/2, and WebSocket parts. Events, lines and words arrive without waiting for more | `internal/secrets` `TestPauseInSecretShowsNothing`, `TestReaderDoesNotWait`, `FuzzReader`, `internal/proxy` `TestPausedAnswersShowNothing`, `TestPausedWebSocketShowsNothing` |
| What still shows the start of a secret: an answer without a length that stops there, and an echo cut at a fixed length, with the cut moved by the path. The last word of a finished answer without a length arrives | `internal/proxy` `TestAnswerThatEndsInSecret` |
| An echoed guess gets the same bytes back, in the same pieces, whether or not it starts a secret (response end, cut-off, every read size from 1 byte to 64 KB, around 256 KB, a pause after the guess, WebSocket fragments) | `internal/secrets` `TestReader*Oracle`, `TestReaderPiecesAtReadBoundaries`, `TestReaderPauseAfterGuess`, `internal/proxy` `TestWebSocketFramesGiveNoGuessingOracle` |
| Config errors: 20 kinds, all reported at once; secret file permissions | `internal/config` |
| CA key mode, leaf certificates for names and IPs, cache | `internal/ca` |
| OAuth: code exchange with PKCE, refresh, refresh token rotation, one refresh at a time per connection, access tokens per agent, scope narrowing, DPoP proofs and nonce retry at the token endpoint and the API, dead refresh token not retried, revocation, login state check | `internal/oauth` (against a strict fake authorization server in `oauthtest`) |
| OAuth through the proxy: agent sends a placeholder, upstream sees a short-lived token, token removed from responses and logs | `internal/proxy` `TestOAuth*` |
| Private file checks and atomic writes. On Windows: who may read and change files and folders in every kind of place, what KryptCode closes, and what it leaves alone; also by hand with a second Windows account, FAT32 and exFAT drives and a network share | `internal/fsutil`, `cmd/kryptcode` `TestOldOpenFolderIsClosed`, `TestSharedFolderKeepsItsRights`, `TestOwnFiles*` |
| MCP: allowed, denied, asked and per-agent tool calls; denied calls never reach the server; notifications and batches; duplicate keys, case-variant keys, trailing data, invalid UTF-8, oversized and compressed bodies; every path on the host checked; placeholder checks still run after; denied tools hidden in JSON and event-stream lists; approver called only for `ask` | `internal/mcp`, `internal/proxy` `TestMCP*` |
| Terminal approvals: yes, no, always (per agent and tool, or per agent, method and host), unknown answers re-asked, timeout, agent gives up, closed input, input typed before the question ignored, one question at a time, agent text cannot send control characters to the terminal | `internal/approve`; also run end to end in a pseudo-terminal with curl |
| MCP sign-in: discovery from the 401 hint and from the well-known path, client registration, sign-in, refresh and revocation with the saved client, resource sent on every token request; metadata for another resource or issuer refused, non-https resources refused | `internal/oauth` `TestMCP*`, `internal/config` |
| Echoed secrets in base64 (standard, URL-safe, padded or not, every offset) and hex, plain and gzip; 2,000 random secrets at every alignment; no false matches in 4 MB of random base64 and hex | `internal/secrets` `TestEncoded*`, `internal/proxy` `TestEncodedEchoesAreScrubbed` |
| WebSocket: server messages scrubbed (text, binary, a secret split across fragments with a ping between them, sent on as one frame, 64-bit lengths, close frame kept); compression offer removed; compressed, reserved, or out-of-order frames close the connection | `internal/proxy` `TestWebSocket*` |
| `why` gives the gateway's answer: over 1,000 requests (agents, hosts, ports, paths, methods, MCP tools, GraphQL) sent through a real gateway and compared on decision, reason, rule and placeholders; every placeholder in every part of a request compared with what was swapped; nothing dialed, asked or logged; no known key printed | `internal/proxy` `TestExplain*`, `cmd/kryptcode` `TestWhy*` |
| Keys from the keychain and 1Password, with stand-ins for `security` and `op`: empty, multi-line, binary, oversized and hex-looking values; locked, signed out, refused, missing, hanging and chatty tools; one prompt per key; no key in arguments or errors; `op` on `PATH` not run; tools others can change refused; `op` started by no command, flag or config; prompts only after the rest of the config is valid, and only for `run` and `check --read-keys`, tried for every other command | `internal/keystore`, `internal/config` `TestKeyStore*`, `TestOnePassword*`, `cmd/kryptcode` `TestNothingStartsOp`, `TestVault*` |
| The lock (`exec --lock`): every way around KryptCode is tried without the lock, where it has to work, and then with it, where it has to fail: TCP and UDP to this machine and its network address, abstract and file system Unix sockets, KryptCode's files, other processes. On Linux, sockets that a program outside makes after the start, reached 15 ways, and five races in which the agent swaps the file, the path, the folder, the address or the descriptor while its `connect` is decided. Nested namespaces, replaced folders, inherited descriptors, exit codes, signals, a killed `exec`, processes left behind, and the cases in which it has to refuse. On macOS also the things that system programs do for others: launchd jobs, `open`, Apple events, the keychain, the clipboard, disk images, downloads, `lldb` (these run without the lock only with `KRYPTCODE_TEST_SERVICES=1`, because that changes things in the account), the `security` tool with a real keychain, and name lookups in about 30 ways, checked against a recording of the traffic (`KRYPTCODE_TEST_CAPTURE=1`, needs `sudo`) | `cmd/kryptcode` `TestLock*`, `internal/lock` (Linux and macOS, not as root; `KRYPTCODE_TEST_LOCK=require` fails instead of skipping where the system does not allow the lock) |
| Starter config parses; `exec` removes real secrets from the agent's environment | `cmd/kryptcode` |

Fuzz targets: `FuzzReader` (streaming replacer), `FuzzSplitHostPort`, `FuzzCleanPath`, `FuzzParse` (MCP messages: whatever KryptCode accepts, a case-insensitive reader that keeps the last duplicate must read the same method and tool), `FuzzParseDocument` (GraphQL documents), `FuzzAuthParam` (`WWW-Authenticate` headers) and `FuzzScan` (workflow files for `kryptcode scan`). Fuzzing found two bugs, both fixed with regression tests: IPv6 addresses ending in `::` were rejected, and a double-encoded path (`%252e%252e`) got past the `..` check.

The tests were also checked by breaking the code on purpose (no response redaction, secrets bound to every host, no header redaction, no trailer redaction, wrong location check, no audit redaction, OAuth refresh not serialized, access token not removed, dead refresh token retried, no DPoP nonce retry, no scope narrowing, no MCP check, no event-stream hiding, no UTF-8 check, notifications answered as tool errors). Each break made at least one test fail.

## Real agents and servers

Checked by hand on a lab machine with a fake model API, the reference MCP server (`server-everything`), the MCP SDK's example OAuth server, and `oidc-provider` as a standards-strict authorization server:

| Client or server | What passed |
|---|---|
| Claude Code, Codex CLI, OpenCode, MCP Python SDK | key swap, allow, ask (once and always), deny, hidden tools, blocked exfiltration, plain, hex and base64 echoes scrubbed |
| MCP SDK example OAuth server | `kryptcode login` with discovery, client registration, PKCE and a resource-bound token; Claude Code calls the server's tools |
| `oidc-provider` | DPoP-bound tokens, refresh before expiry, refresh-token rotation saved across restarts, one refresh for many parallel requests, a server that forgot the client asks for a new sign-in, a new sign-in is used without a restart |

## Not covered yet

- 1Password. The code that reads from it is tested only with a stand-in for `op`, so the config refuses `from_1password` and `op_path` until it has run against the real app.
- The real macOS keychain is tested by hand and not by the test suite: on macOS 26 (Apple silicon) and macOS 15 (Intel), with made-up keys in a keychain made for the test. That covered values read back exactly, Allow, Always Allow, Deny, a wrong password, an unanswered prompt, a locked keychain on the screen and over SSH, and a look for the key in processes, output and the audit log. Not covered: items added in the Keychain Access app, and iCloud Keychain.
- Cursor end to end, OpenClaw as an installed service (OpenClaw itself was run by hand on Linux), and hosted MCP servers that need a real account (for example GitHub or Notion).
- Memory use under many large concurrent streams.
