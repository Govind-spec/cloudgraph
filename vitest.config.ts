import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['packages/*/test/**/*.test.ts'],
    // Property tests and whole-organization runs take seconds, and longer on a busy CI machine.
    testTimeout: 180_000,
    hookTimeout: 180_000,
    coverage: {
      provider: 'v8',
      include: ['packages/engine/src/**/*.ts', 'packages/cli/src/**/*.ts'],
      exclude: ['**/index.ts', '**/types.ts', '**/bundle.ts'],
    },
  },
});
