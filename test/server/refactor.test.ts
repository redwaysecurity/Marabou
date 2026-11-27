import { describe, expect, it } from 'vitest';
import { MarabouError } from '../../src/core/index.js';
import { runReachability } from '../../src/reachability/index.js';

/**
 * The retrocompatible refactor: `runReachability` accepts EITHER `specsPath`
 * (a file) or pre-parsed `specs`. With neither it must fail fast with a clear
 * MarabouError — before touching the lockfile or Jelly.
 */
describe('runReachability specs source', () => {
  it('throws a clear error when neither specsPath nor specs is provided', async () => {
    await expect(runReachability({ projectPath: '/nonexistent' })).rejects.toBeInstanceOf(MarabouError);
  });
});
