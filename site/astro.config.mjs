import { defineConfig } from 'astro/config';
import tableCodeWrap from './src/lib/table-code-wrap.mjs';

export default defineConfig({
  site: process.env.SITE_URL || 'https://kryptcode.com',
  output: 'static',
  integrations: [tableCodeWrap()],
  trailingSlash: 'never',
  build: { inlineStylesheets: 'always', format: 'file' },
  compressHTML: true,
  markdown: {
    syntaxHighlight: 'shiki',
    shikiConfig: {
      themes: { light: 'github-light-default', dark: 'github-dark-default' },
      defaultColor: false,
      wrap: false,
    },
  },
});
