export const faqs: { q: string; a: string }[] = [
  {
    q: 'Do I need to change my agent?',
    a: 'No. KryptCode works through the standard HTTPS_PROXY setting and a local certificate authority. kryptcode exec starts your agent with both set, the placeholders in place and the real secrets removed from its environment.',
  },
  {
    q: 'Is KryptCode a sandbox?',
    a: 'Not by itself. It controls what an agent can do through its normal network tools, and an agent with an unrestricted shell as your user can go around it. On Linux (5.12 or later) and macOS, kryptcode exec --lock has the operating system close that way: the agent reaches the network only through KryptCode and cannot read its files. On Windows, run KryptCode and the agent in containers, so that KryptCode is the only way out.',
  },
  {
    q: 'Where do my real secrets live?',
    a: 'In KryptCode\u2019s own process: read from its environment, from a file or from the macOS keychain when it starts. OAuth sign-ins are saved in ~/.kryptcode as JSON files that only your user can read, and the refresh tokens in them never go to an agent.',
  },
  {
    q: 'Does KryptCode send data anywhere?',
    a: 'No telemetry and no account. It only connects to the hosts your agents call and your rules allow, and to the OAuth providers you sign in to.',
  },
  {
    q: 'Which agents does it work with?',
    a: 'Claude Code, Codex and OpenCode were tested end to end through KryptCode, along with the official MCP Python SDK client. OpenClaw, Grok Build, Muse Code and GitHub Copilot CLI were checked with made-up keys and a test server. All of them have a setup guide. Anything that honors HTTPS_PROXY and a CA file should work: Node, Python, Go, curl and git.',
  },
  {
    q: 'What about the local certificate authority?',
    a: 'KryptCode makes its own CA on your machine so it can read the agent\u2019s HTTPS traffic. kryptcode exec trusts it only in the agent\u2019s environment, not system-wide. Keep ~/.kryptcode/ca-key.pem private: anyone with it can impersonate sites to programs that trust the CA.',
  },
  {
    q: 'Does it support local MCP servers?',
    a: 'Not yet. KryptCode sees remote MCP servers over HTTP. Local servers that run as a subprocess over stdin and stdout never reach the network.',
  },
  {
    q: 'Which platforms does it run on?',
    a: 'macOS (13 or newer), Windows (10 or Server 2016, or newer) and Linux (kernel 3.2 or newer), each on amd64 and arm64. Each release has binaries for all six, with a signed checksum file and build provenance, and the one-line installers cover all of them.',
  },
  {
    q: 'What does it cost?',
    a: 'Nothing. KryptCode is open source under the Apache License 2.0.',
  },
  {
    q: 'How do I report a security problem?',
    a: 'Privately, with the Report a vulnerability form on the repository\u2019s Security tab or the form on the security page. If you prefer email, write to security@kryptcode.com. The security page has the details and response times. Please do not open a public issue for it.',
  },
];
