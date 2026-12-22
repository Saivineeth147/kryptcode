import type { APIRoute } from 'astro';
import { getCollection } from 'astro:content';
import { docsNav } from '../data/docs-nav';

export const GET: APIRoute = async ({ site }) => {
  const base = (site ?? new URL('https://kryptcode.com')).origin;
  const entries = await getCollection('docs');
  const desc = new Map(entries.map((e) => [e.id === 'index' ? '' : e.id, e.data.description]));
  desc.set('faq', 'Short answers to the questions people ask first about KryptCode.');
  const lines = [
    '# KryptCode',
    '',
    '> The secrets and permissions gateway for AI coding agents. A local HTTPS gateway: agents hold placeholders, real keys are added only for the hosts you allow, echoed keys are scrubbed, MCP tools and OAuth are governed per agent, and every decision is logged. One Go binary, Apache-2.0.',
    '',
    `Every docs page is also available as Markdown at the same address with .md added (for example ${base}/docs/install.md).`,
    '',
  ];
  for (const g of docsNav) {
    lines.push(`## ${g.label}`, '');
    for (const i of g.items) {
      const md = `${base}/docs/${i.slug || 'index'}.md`;
      lines.push(`- [${i.label}](${md}): ${desc.get(i.slug) ?? ''}`);
    }
    lines.push('');
  }
  lines.push('## Optional', '', `- [Repo checker](${base}/check): check a public repository's GitHub Actions workflows for AI agents that outsiders can steer, in the browser.`, `- [Study](${base}/research): who can start the AI agents in the CI of 1,000 popular repositories, hand-checked.`, `- [Leak test](${base}/benchmark): 22 attacks run through KryptCode, OneCLI and Agent Vault.`, `- [Security policy](${base}/security)`, `- [Source code](https://github.com/Saivineeth147/kryptcode)`, '');
  return new Response(lines.join('\n'), { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
};
