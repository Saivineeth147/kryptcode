export interface NavItem {
  slug: string; // '' is the docs home
  label: string;
}
export interface NavGroup {
  label: string;
  items: NavItem[];
}

export const docsNav: NavGroup[] = [
  {
    label: 'Get started',
    items: [
      { slug: '', label: 'Overview' },
      { slug: 'install', label: 'Install' },
      { slug: 'quickstart', label: 'Quick start' },
    ],
  },
  {
    label: 'Agents',
    items: [
      { slug: 'agents/claude-code', label: 'Claude Code' },
      { slug: 'agents/codex', label: 'Codex' },
      { slug: 'agents/opencode', label: 'OpenCode' },
      { slug: 'agents/openclaw', label: 'OpenClaw' },
      { slug: 'agents/grok-build', label: 'Grok Build' },
      { slug: 'agents/muse-code', label: 'Muse Code' },
      { slug: 'agents/copilot-cli', label: 'Copilot CLI' },
      { slug: 'agents/plugins', label: 'Agent plugins' },
      { slug: 'agents/other', label: 'Any other agent' },
    ],
  },
  {
    label: 'Guides',
    items: [
      { slug: 'secrets', label: 'Secrets and placeholders' },
      { slug: 'rules', label: 'Rules' },
      { slug: 'oauth', label: 'OAuth broker' },
      { slug: 'mcp', label: 'MCP tool rules' },
      { slug: 'audit-log', label: 'Audit log' },
      { slug: 'hardening', label: 'Hardening' },
      { slug: 'scan', label: 'Scanning CI workflows' },
    ],
  },
  {
    label: 'Reference',
    items: [
      { slug: 'configuration', label: 'Configuration' },
      { slug: 'cli', label: 'CLI' },
      { slug: 'examples', label: 'Example configs' },
      { slug: 'refusals', label: 'Refusal codes' },
      { slug: 'architecture', label: 'Architecture' },
    ],
  },
  {
    label: 'Security',
    items: [
      { slug: 'threat-model', label: 'Threat model' },
      { slug: 'testing', label: 'Testing' },
    ],
  },
  {
    label: 'Help',
    items: [
      { slug: 'troubleshooting', label: 'Troubleshooting' },
      { slug: 'uninstall', label: 'Upgrade and uninstall' },
      { slug: 'faq', label: 'FAQ' },
      { slug: 'changelog', label: 'Changelog' },
    ],
  },
];

export const flatNav: NavItem[] = docsNav.flatMap((g) => g.items);
export const docHref = (slug: string) => (slug ? `/docs/${slug}` : '/docs');
