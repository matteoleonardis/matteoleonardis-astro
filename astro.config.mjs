import { defineConfig } from 'astro/config';

import node from '@astrojs/node';

export default defineConfig({
  site: 'https://www.matteoleonardis.it',

  adapter: node({
    mode: 'standalone',
  }),
});