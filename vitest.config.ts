import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

const web = (p: string) => fileURLToPath(new URL(`./web/node_modules/${p}`, import.meta.url));

export default defineConfig({
  // `test/web` renders components from `web/src`; React is installed for the web
  // app only, so a test's own `react` import is pointed at that copy (the one the
  // component itself resolves), never at a second one.
  resolve: { alias: { react: web('react'), 'react-dom': web('react-dom') } },
  test: {
    include: ['test/**/*.test.ts'],
    environment: 'node',
    globals: false,
  },
});
