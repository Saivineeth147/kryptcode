import type { APIRoute } from 'astro';
import { getCollection } from 'astro:content';
import { faqs } from '../../data/faq';

export async function getStaticPaths() {
  const entries = await getCollection('docs');
  const pages = entries.map((e) => ({
    params: { slug: e.id },
    props: { text: `# ${e.data.title}\n\n> ${e.data.description}\n\n${(e.body ?? '').trim()}\n` },
  }));
  pages.push({
    params: { slug: 'faq' },
    props: {
      text: `# FAQ\n\n> Short answers to the questions people ask first about KryptCode.\n\n${faqs.map((f) => `## ${f.q}\n\n${f.a}\n`).join('\n')}`,
    },
  });
  return pages;
}

export const GET: APIRoute = ({ props }) =>
  new Response(props.text as string, { headers: { 'Content-Type': 'text/markdown; charset=utf-8' } });
