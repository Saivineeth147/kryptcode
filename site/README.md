# kryptcode.com

The project website. Static, built with [Astro](https://astro.build), no tracking.

```sh
cd site
npm ci
npm run dev     # http://localhost:4321
npm run build   # output in site/dist
```

Facts on the page (commands, output, comparison rows) come from the code, the docs and the projects' own READMEs. When behavior changes, update the page in the same change. The terminal demo in `src/components/Terminal.astro` is real output; record it again rather than editing it by hand.
