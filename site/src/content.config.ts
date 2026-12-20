import { defineCollection, z } from 'astro:content';
import { glob } from 'astro/loaders';

const docs = defineCollection({
  loader: glob({ pattern: '**/*.md', base: './src/content/docs' }),
  schema: z.object({
    title: z.string(),
    description: z.string(),
    // repository file this page is copied from by scripts/sync-docs.mjs
    source: z.string().optional(),
  }),
});

export const collections = { docs };
