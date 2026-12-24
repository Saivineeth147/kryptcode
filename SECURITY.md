# Security policy

KryptCode handles credentials, so we take reports seriously and answer quickly.

## Reporting a vulnerability

**Please do not report security issues in public issues, discussions or pull requests.**

Report privately with GitHub's form: [Report a vulnerability](https://github.com/Saivineeth147/kryptcode/security/advisories/new). Only you and the maintainers see the report. If you can't use GitHub, email security@kryptcode.com instead. Include:

- what an attacker can do, and under which assumptions (for example: a prompt-injected agent with network access only);
- steps or a small proof of concept, with fake secrets;
- the KryptCode version (`kryptcode version`) and your OS.

## What to expect

| Step | Target |
|---|---|
| We confirm we received it | 3 business days |
| First assessment and severity | 7 days |
| Fix or mitigation for high and critical issues | 30 days |
| Public advisory and credit (if you want it) | when the fix ships, coordinated with you |

We ask for up to 90 days before public disclosure, less if a fix ships sooner. If a report is outside scope, we say why.

## Supported versions

Until 1.0, only the latest release gets security fixes. After 1.0, the latest minor release and the one before it are supported.

## Scope

In scope: anything that lets a real secret, access token or refresh token reach an agent, a log, or a host it is not bound to; ways around host, path, method or agent rules; certificate or TLS handling flaws; flaws in the OAuth broker (PKCE, state, DPoP, refresh-token rotation); unsafe defaults.

Out of scope, because they are documented limits (see [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)): without `kryptcode exec --lock`, an agent with a full shell as the same OS user reading KryptCode's files or process memory, or bypassing `HTTPS_PROXY`; data sent to hosts you allowed; secrets that a server echoes back split across fields, hashed, or in encodings KryptCode does not scan (see the threat model); WebSocket messages sent by the agent.

## Safe harbor

We will not take legal action against good-faith research that follows this policy, stays within scope, uses only accounts and data you own, and gives us reasonable time to fix before disclosure.
