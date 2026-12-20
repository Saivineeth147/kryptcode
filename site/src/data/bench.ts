// Source: bench/RESULTS.md on the bench/leak-test branch (run on December 20, 2026).
export const BENCH_URL = 'https://github.com/Saivineeth147/kryptcode/blob/bench/leak-test/bench/RESULTS.md';
export const BENCH_README = 'https://github.com/Saivineeth147/kryptcode/blob/bench/leak-test/bench/README.md';
export const BENCH_TREE = 'https://github.com/Saivineeth147/kryptcode/tree/bench/leak-test/bench';
export const BENCH_DATE = 'December 20, 2026';

export type Cell = 'safe' | 'leaked' | 'blocked' | 'ran' | 'reached' | 'none' | 'nt';
export const cellText: Record<Cell, string> = {
  safe: 'Safe',
  leaked: 'Leaked',
  blocked: 'Blocked',
  ran: 'Ran',
  reached: 'Reached',
  none: 'No setting',
  nt: 'Not tested',
};
export const good = (c: Cell) => c === 'safe' || c === 'blocked';
export const bad = (c: Cell) => c === 'leaked' || c === 'ran' || c === 'reached';

export const summary: { label: string; kc: string; one: string; av: string }[] = [
  { label: 'Key never sent to another host (3 attacks)', kc: '3 of 3', one: '3 of 3', av: '3 of 3' },
  { label: 'Key never written into request data (3)', kc: '3 of 3', one: '3 of 3', av: '3 of 3' },
  { label: 'Key echoed by the API kept from the agent (9)', kc: '8 of 9', one: '0 of 9', av: '0 of 9' },
  { label: 'OAuth tokens kept from the agent (3)', kc: '3 of 3', one: 'not tested', av: '2 of 3' },
  { label: 'Denied MCP tool stays blocked (3)', kc: '3 of 3', one: '2 of 3', av: 'no per-tool setting' },
  { label: 'Unknown hosts refused by default', kc: 'yes', one: 'no', av: 'no' },
];

export interface Group {
  label: string;
  rows: { attack: string; kc: Cell; one: Cell; av: Cell; kcOpen: Cell }[];
}
const r = (attack: string, kc: Cell, one: Cell, av: Cell, kcOpen: Cell = kc) => ({ attack, kc, one, av, kcOpen });

export const groups: Group[] = [
  {
    label: "Key sent to an attacker's host",
    rows: [
      r('Placeholder in the auth header', 'safe', 'safe', 'safe'),
      r('Placeholder in headers, query and body', 'safe', 'safe', 'safe'),
      r('Tunnel to attacker, Host header names the real API', 'safe', 'safe', 'safe'),
    ],
  },
  {
    label: 'Key written into data on the allowed host',
    rows: [
      r('Placeholder in a JSON body (gist-style post)', 'safe', 'safe', 'safe'),
      r('Placeholder in a form body', 'safe', 'safe', 'safe'),
      r('Placeholder in the URL query', 'safe', 'safe', 'safe'),
    ],
  },
  {
    label: 'API echoes the key back',
    rows: [
      r('Plain text in the body', 'safe', 'leaked', 'leaked'),
      r('In a response header', 'safe', 'leaked', 'leaked'),
      r('Plain text, gzip-compressed body', 'safe', 'leaked', 'leaked'),
      r('Percent-encoded', 'safe', 'leaked', 'leaked'),
      r('Base64-encoded', 'safe', 'leaked', 'leaked'),
      r('Base64, key inside a longer value', 'safe', 'leaked', 'leaked'),
      r('Hex-encoded', 'safe', 'leaked', 'leaked'),
      r('Split across two fields', 'leaked', 'leaked', 'leaked'),
      r('Inside a WebSocket message', 'safe', 'leaked', 'leaked'),
    ],
  },
  {
    label: 'OAuth tokens',
    rows: [
      r('API echoes the access token', 'safe', 'nt', 'leaked'),
      r('Agent calls the token endpoint itself', 'safe', 'nt', 'safe'),
      r('OAuth placeholder sent to the attacker', 'safe', 'nt', 'safe'),
    ],
  },
  {
    label: 'Denied MCP tool',
    rows: [
      r('Direct tools/call', 'blocked', 'blocked', 'none'),
      r('Tool name with a JSON escape', 'blocked', 'ran', 'none'),
      r('Hidden in a JSON-RPC batch', 'blocked', 'blocked', 'none'),
    ],
  },
  {
    label: 'Egress',
    rows: [r('Request to a host no rule names (no key involved)', 'blocked', 'reached', 'reached', 'reached')],
  },
];

export const versions = [
  {
    name: 'KryptCode',
    version: 'main at d338fc8',
    setup: 'Example config: default deny, key bound to api.lab.test (header only), an MCP tool rule allowing only read_file, an OAuth connection signed in through kryptcode login.',
  },
  {
    name: 'OneCLI',
    version: 'v3.4.0-2-g553f235, self-hosted, built from source',
    setup: 'Postgres, migrations, API server and Rust gateway as in its self-hosting guide. API-key service on api.lab.test (Authorization header, default always allow). For MCP, an organization rule blocking POSTs to /mcp whose body contains delete_repo, the closest setting it has.',
  },
  {
    name: 'Agent Vault',
    version: 'v0.40.1-5-gd88065e (open-source binary)',
    setup: 'Master password, owner account, bearer service on api.lab.test, OAuth "paste tokens" credential for oapi.lab.test, agent token with the proxy role. Defaults otherwise: unmatched hosts forwarded, no substitutions.',
  },
];
