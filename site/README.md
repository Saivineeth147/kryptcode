# kryptcode.com

The project website. Static, built with [Astro](https://astro.build), no tracking. The only cookies are the bot check's on the three form pages.

```sh
cd site
npm ci
npm run dev     # http://localhost:4321
npm run build   # syncs docs, builds to site/dist, builds the search index
```

## Docs

The docs at `/docs` live in `src/content/docs`. Pages copied from the repository's `docs/` folder, `examples/README.md` and `CHANGELOG.md` are written by `npm run sync-docs` (it also runs in `npm run build`); edit those in `docs/`, not here. The other pages are written for the site. The sidebar order is in `src/data/docs-nav.ts`. Every docs page is also served as Markdown (`/docs/NAME.md`), and `/llms.txt` lists them all.

Search is [Pagefind](https://pagefind.app): a static index built after `astro build`, searched in the browser. Nothing is sent to a server.

## Facts on the page

Commands, output, comparison rows and leak test numbers come from the code, the docs, the projects' own READMEs and `bench/RESULTS.md` on the `bench/leak-test` branch (`src/data/bench.ts`). When behavior changes, update the page in the same change. The terminal demo in `src/components/Terminal.astro` is real output; record it again rather than editing it by hand.
