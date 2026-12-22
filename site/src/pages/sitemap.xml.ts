import type { APIRoute } from 'astro';
import { getCollection } from 'astro:content';

export const GET: APIRoute = async ({ site }) => {
  const base = (site ?? new URL('https://kryptcode.com')).origin;
  const docs = (await getCollection('docs')).map((e) => (e.id === 'index' ? '/docs' : `/docs/${e.id}`));
  const paths = ['/', '/check', '/research', '/benchmark', '/security', '/contact', '/conduct', '/privacy', '/docs/faq', ...docs];
  const body = `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${paths
    .map((p) => `  <url><loc>${base}${p === '/' ? '/' : p}</loc><lastmod>2026-12-20</lastmod></url>`)
    .join('\n')}\n</urlset>\n`;
  return new Response(body, { headers: { 'Content-Type': 'application/xml; charset=utf-8' } });
};
