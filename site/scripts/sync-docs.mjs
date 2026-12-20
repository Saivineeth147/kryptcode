// Copies the repository's Markdown docs into the site's docs collection, so
// the website shows the same text as the repo. Run from site/:
//   node scripts/sync-docs.mjs
// It does nothing when ../docs is missing (for example in a build that only
// has the site folder), and the committed copies are used instead.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, normalize, posix } from 'node:path';
import { fileURLToPath } from 'node:url';

const site = join(dirname(fileURLToPath(import.meta.url)), '..');
const repo = join(site, '..');
const out = join(site, 'src/content/docs');
const REPO_URL = 'https://github.com/Saivineeth147/kryptcode';

// repo file -> site slug and short description
const pages = {
  'docs/OAUTH.md': ['oauth', 'Sign in once with kryptcode login. Refresh tokens stay in KryptCode, agents get short-lived, per-agent access tokens.'],
  'docs/MCP.md': ['mcp', 'Allow, ask or deny each tool on remote MCP servers, per agent, and sign in to MCP servers that use OAuth.'],
  'docs/ARCHITECTURE.md': ['architecture', 'How a request flows through KryptCode, from the agent to the upstream host.'],
  'docs/THREAT_MODEL.md': ['threat-model', 'What KryptCode protects against, and the limits it does not cover yet.'],
  'docs/TESTING.md': ['testing', 'How KryptCode is tested: real clients, fake servers, and a check that no secret reaches a log.'],
  'docs/agents/claude-code.md': ['agents/claude-code', 'Run Claude Code through KryptCode.'],
  'docs/agents/codex.md': ['agents/codex', 'Run Codex through KryptCode.'],
  'docs/agents/opencode.md': ['agents/opencode', 'Run OpenCode through KryptCode.'],
  'docs/agents/openclaw.md': ['agents/openclaw', 'Run OpenClaw through KryptCode.'],
  'CHANGELOG.md': ['changelog', 'Every notable change to KryptCode.'],
};
const slugOf = Object.fromEntries(Object.entries(pages).map(([k, [s]]) => [k, s]));

if (!existsSync(join(repo, 'docs'))) {
  console.log('sync-docs: ../docs not found, using committed copies');
  process.exit(0);
}

function rewriteLink(from, href) {
  if (/^([a-z]+:|#|\/)/i.test(href)) return href;
  const [path, hash = ''] = href.split('#');
  const target = posix.normalize(posix.join(posix.dirname(from), path));
  const frag = hash ? `#${hash}` : '';
  if (slugOf[target]) return `/docs/${slugOf[target]}${frag}`;
  if (target === 'README.md') return `${REPO_URL}#readme`;
  const isDir = !/\.[a-z0-9]+$/i.test(target);
  return `${REPO_URL}/${isDir ? 'tree' : 'blob'}/main/${target}${frag}`;
}

mkdirSync(join(out, 'agents'), { recursive: true });
for (const [src, [slug, description]] of Object.entries(pages)) {
  let text = readFileSync(join(repo, normalize(src)), 'utf8').replace(/\r\n/g, '\n');
  const m = text.match(/^# (.+)\n+/);
  if (!m) throw new Error(`${src}: no title`);
  const title = m[1].trim();
  text = text.slice(m[0].length);
  // Links outside code fences.
  const parts = text.split(/(```[\s\S]*?```)/);
  text = parts
    .map((p, i) => (i % 2 ? p : p.replace(/\]\(([^)\s]+)\)/g, (_, h) => `](${rewriteLink(src, h)})`)))
    .join('');
  const fm = ['---', `title: ${JSON.stringify(title)}`, `description: ${JSON.stringify(description)}`, `source: ${JSON.stringify(src)}`, '---', ''];
  const dest = join(out, `${slug}.md`);
  mkdirSync(dirname(dest), { recursive: true });
  writeFileSync(dest, fm.join('\n') + text.trimEnd() + '\n');
}
console.log(`sync-docs: ${Object.keys(pages).length} pages`);
