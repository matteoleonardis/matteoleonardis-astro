import { defineConfig } from 'astro/config';

import node from '@astrojs/node';

import sitemap from '@astrojs/sitemap';

export default defineConfig({
    site: 'https://www.matteoleonardis.it',

    adapter: node({
        mode: 'standalone',
    }),

    integrations: [sitemap()],

    build: {
        inlineStylesheets: 'always',
    },
});
