import { promises as fsp } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, it, expect } from 'vitest';
import {
  APPROX_HEAP_MB_ENV,
  HEAP_MB_ENV,
  adoptApproxHeapCap,
  adoptHeapCapForWorkers,
  capApplied,
  currentHeapCapMb,
  forkMemoryBudgetBytes,
  jellyHeapMb,
  jellyMemoryBudgetBytes,
  jobMemoryBudgetBytes,
  readDotEnvHeapMb,
  readDotEnvRaw,
  resolveApproxHeapMb,
  resolveApproxHeapMbWithDotEnv,
  resolveHeapMb,
  resolveHeapMbWithDotEnv,
  withMaxOldSpace,
  workerExecArgv,
} from '../../src/util/heap.js';

const env = (v?: string): NodeJS.ProcessEnv => (v === undefined ? {} : { [HEAP_MB_ENV]: v });

describe('resolveHeapMb', () => {
  it('is undefined when unset — behavior is unchanged unless the user opts in', () => {
    expect(resolveHeapMb({})).toBeUndefined();
    expect(resolveHeapMb(env(''))).toBeUndefined();
    expect(resolveHeapMb(env('   '))).toBeUndefined();
  });

  it('parses a valid MB value', () => {
    expect(resolveHeapMb(env('8192'))).toBe(8192);
    expect(resolveHeapMb(env(' 2048 '))).toBe(2048);
  });

  it('ignores an invalid value instead of failing the run (a .env typo is not fatal)', () => {
    for (const bad of ['abc', '8gb', '-1', '0', '511', '1.5', 'Infinity', 'NaN'])
      expect(resolveHeapMb(env(bad)), bad).toBeUndefined();
  });
});

describe('forkMemoryBudgetBytes', () => {
  it('keeps the 3 GB default when no cap is configured', () => {
    expect(forkMemoryBudgetBytes({})).toBe(3 * 1024 * 1024 * 1024);
  });

  it('FOLLOWS a raised cap, so concurrency cannot overcommit the host', () => {
    // 8 GB heap must budget MORE than 8 GB of RSS (heap cap excludes non-heap memory).
    const budget = forkMemoryBudgetBytes(env('8192'));
    expect(budget).toBeGreaterThan(8 * 1024 * 1024 * 1024);
    expect(budget).toBe(Math.round(8192 * 1.25 * 1024 * 1024));
  });

  it('scales monotonically with the configured cap', () => {
    expect(forkMemoryBudgetBytes(env('16384'))).toBeGreaterThan(forkMemoryBudgetBytes(env('4096')));
  });
});

describe('capApplied (drives the "cap not in effect" warning)', () => {
  it('accepts V8 reporting slightly MORE than the flag (young generation)', () => {
    // `--max-old-space-size=8192` reports ~8244 MB — must not warn.
    expect(capApplied(8192, 8244)).toBe(true);
    expect(capApplied(8192, 8192)).toBe(true);
  });

  it('detects the cap NOT being applied (the CLI orchestrator case)', () => {
    // Configured 8192, but the process kept Node's ~4 GB default.
    expect(capApplied(8192, 4144)).toBe(false);
  });

  it('reads a plausible cap for the current process', () => {
    expect(currentHeapCapMb()).toBeGreaterThan(128);
  });
});

describe('withMaxOldSpace', () => {
  const loader = ['--require', '/x/tsx/preflight.cjs', '--import', 'file:///x/tsx/loader.mjs'];

  it('preserves the parent flags — dropping the tsx loader would break the .ts child', () => {
    expect(withMaxOldSpace(loader, 8192)).toEqual([...loader, '--max-old-space-size=8192']);
  });

  it('returns the parent flags untouched when no cap is configured', () => {
    expect(withMaxOldSpace(loader, undefined)).toEqual(loader);
  });

  it('replaces a cap the parent already had (ours wins, no duplicate flag)', () => {
    const withCap = [...loader, '--max-old-space-size=2048'];
    expect(withMaxOldSpace(withCap, 8192)).toEqual([...loader, '--max-old-space-size=8192']);
  });

  it('strips the parent cap when unset, rather than inheriting a stale one', () => {
    expect(withMaxOldSpace([...loader, '--max-old-space-size=2048'], undefined)).toEqual(loader);
  });

  it('handles the underscore and space-separated flag spellings', () => {
    expect(withMaxOldSpace(['--max_old_space_size=2048', ...loader], 4096)).toEqual([
      ...loader,
      '--max-old-space-size=4096',
    ]);
    expect(withMaxOldSpace(['--max-old-space-size', '2048', ...loader], 4096)).toEqual([
      ...loader,
      '--max-old-space-size=4096',
    ]);
  });
});

/**
 * The CLI reads the cap from `.env` because that is where the setting is
 * documented to live (`scripts/marabou.sh` exports it for the server, but the CLI
 * never read it — so a configured cap silently did nothing there, which is how a
 * real large-app run aborted at Node's 4 GB default).
 */
describe('readDotEnvHeapMb', () => {
  const dirs: string[] = [];
  afterAll(async () => {
    for (const d of dirs) await fsp.rm(d, { recursive: true, force: true });
  });
  async function envFile(content: string): Promise<string> {
    const dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'marabou-dotenv-'));
    dirs.push(dir);
    const file = path.join(dir, '.env');
    await fsp.writeFile(file, content, 'utf8');
    return file;
  }

  it('reads the value, ignoring other keys', async () => {
    expect(readDotEnvHeapMb(await envFile(`DATABASE_URL=postgres://x\n${HEAP_MB_ENV}=8192\nPORT=4000\n`))).toBe(8192);
  });

  it('accepts `export`, quotes and a trailing comment', async () => {
    expect(readDotEnvHeapMb(await envFile(`export ${HEAP_MB_ENV}="6144"\n`))).toBe(6144);
    expect(readDotEnvHeapMb(await envFile(`${HEAP_MB_ENV}=6144  # bump for big apps\n`))).toBe(6144);
  });

  it('treats a commented-out line as unset (the .env.example shape)', async () => {
    expect(readDotEnvHeapMb(await envFile(`# ${HEAP_MB_ENV}=8192\n`))).toBeUndefined();
  });

  it('rejects an invalid value instead of guessing (falls back to Node default)', async () => {
    expect(readDotEnvHeapMb(await envFile(`${HEAP_MB_ENV}=abc\n`))).toBeUndefined();
    expect(readDotEnvHeapMb(await envFile(`${HEAP_MB_ENV}=64\n`))).toBeUndefined(); // below MIN
  });

  it('is undefined for a missing file, never a throw', () => {
    expect(readDotEnvHeapMb('/nonexistent/.env')).toBeUndefined();
  });

  it('lets the real environment override the file', async () => {
    // Env set → the file is not even consulted (cwd/.env may or may not exist).
    expect(resolveHeapMbWithDotEnv({ [HEAP_MB_ENV]: '2048' })).toBe(2048);
  });
});

/**
 * The SERVER only forks the analysis, so it needs the value IN `process.env` (that
 * is where `workerExecArgv` and `autoConcurrency` read it) — not a re-exec. Until
 * this existed, `npm run serve` gave every worker Node's default cap in silence,
 * because only `scripts/marabou.sh` ever exported the setting.
 */
describe('adoptHeapCapForWorkers', () => {
  const original = process.env[HEAP_MB_ENV];
  afterAll(() => {
    if (original === undefined) delete process.env[HEAP_MB_ENV];
    else process.env[HEAP_MB_ENV] = original;
  });

  it('publishes the resolved cap into the environment the workers read', () => {
    process.env[HEAP_MB_ENV] = '3072';
    expect(adoptHeapCapForWorkers()).toBe(3072);
    // Normalized, not merely echoed: workerExecArgv/autoConcurrency parse this.
    expect(process.env[HEAP_MB_ENV]).toBe('3072');
    expect(workerExecArgv()).toContain('--max-old-space-size=3072');
  });

  it('leaves the environment untouched when nothing is configured', () => {
    delete process.env[HEAP_MB_ENV];
    // No `.env` in the test's cwd is the common case; if the repo's own `.env` is
    // present it legitimately supplies a value, so only assert the unset branch.
    if (adoptHeapCapForWorkers() === undefined) {
      expect(process.env[HEAP_MB_ENV]).toBeUndefined();
      expect(workerExecArgv().some((a) => a.startsWith('--max-old-space-size'))).toBe(false);
    }
  });
});

describe('jellyHeapMb — the cap actually handed to the Jelly subprocess', () => {
  it('falls back to the historical 8 GB when nothing is configured', () => {
    expect(jellyHeapMb({})).toBe(8192);
  });

  it('HONOURS the configured cap — this is the bug it exists to fix', () => {
    // jellyChildEnv used to pin 8192 unconditionally, so MARABOU_MAX_OLD_SPACE_MB
    // reached Jelly only when scripts/marabou.sh happened to export it. Under
    // `npx tsx src/cli.ts` or `node dist/cli.js` the configured value was ignored.
    expect(jellyHeapMb(env('4096'))).toBe(4096);
    expect(jellyHeapMb(env('12288'))).toBe(12288);
  });

  it('ignores an invalid value rather than failing the run', () => {
    expect(jellyHeapMb(env('not-a-number'))).toBe(8192);
    expect(jellyHeapMb(env('16'))).toBe(8192); // below MIN_HEAP_MB
  });
});

describe('jobMemoryBudgetBytes — worker AND its Jelly tree', () => {
  it('is the MAX of the two, not the sum: the peaks are sequential', () => {
    // The worker spawns Jelly and waits; Jelly peaks and exits; only then does
    // the worker peak (call-graph parse + taint). Summing would budget a job
    // twice over and force concurrency to 1 on any ordinary host.
    for (const e of [{}, env('4096'), env('12288')]) {
      expect(jobMemoryBudgetBytes(e)).toBe(
        Math.max(forkMemoryBudgetBytes(e), jellyMemoryBudgetBytes(e)),
      );
    }
  });

  it('is dominated by Jelly at the default cap — the gap autoConcurrency missed', () => {
    // 4 GB measured for the jelly tree vs a 3 GB worker budget: sizing the pool
    // on the worker alone overcommits the host.
    expect(jellyMemoryBudgetBytes({})).toBeGreaterThan(forkMemoryBudgetBytes({}));
    expect(jobMemoryBudgetBytes({})).toBe(jellyMemoryBudgetBytes({}));
  });

  it('rises with the cap, so raising the cap LOWERS concurrency', () => {
    expect(jobMemoryBudgetBytes(env('16384'))).toBeGreaterThan(jobMemoryBudgetBytes(env('8192')));
    expect(jellyMemoryBudgetBytes(env('4096'))).toBeLessThan(jellyMemoryBudgetBytes(env('8192')));
  });
});

describe('the approx interpreter has a cap of its OWN', () => {
  const aenv = (v: string): NodeJS.ProcessEnv => ({ [APPROX_HEAP_MB_ENV]: v });

  it('is undefined when unset — the interpreter then inherits, exactly as before', () => {
    expect(resolveApproxHeapMb({})).toBeUndefined();
    expect(resolveApproxHeapMb(aenv(''))).toBeUndefined();
  });

  it('parses a valid value and rejects a typo without throwing', () => {
    expect(resolveApproxHeapMb(aenv('2048'))).toBe(2048);
    expect(resolveApproxHeapMb(aenv('abc'))).toBeUndefined();
    expect(resolveApproxHeapMb(aenv('64'))).toBeUndefined(); // below MIN_HEAP_MB
  });

  it('is read from .env, not only from the environment — the CLI gap', async () => {
    // The key used to be server-only: `marabou.sh` exported it, but the CLI read
    // exactly one variable out of the file, so a CLI run left the interpreter on
    // the analysis's allowance — the coupling the setting exists to break.
    const dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'marabou-dotenv-'));
    try {
      const file = path.join(dir, '.env');
      await fsp.writeFile(file, `${HEAP_MB_ENV}=8192\n${APPROX_HEAP_MB_ENV}=2048\n`, 'utf8');
      expect(readDotEnvRaw(file, APPROX_HEAP_MB_ENV)).toBe('2048');
      // The generalized reader must still answer for the key it always served.
      expect(readDotEnvRaw(file, HEAP_MB_ENV)).toBe('8192');
    } finally {
      await fsp.rm(dir, { recursive: true, force: true });
    }
  });

  it('an explicit environment value wins over the file', () => {
    expect(resolveApproxHeapMbWithDotEnv(aenv('3072'))).toBe(3072);
  });

  it('adoptApproxHeapCap normalizes into process.env so Jelly is spawned with it', () => {
    const before = process.env[APPROX_HEAP_MB_ENV];
    try {
      process.env[APPROX_HEAP_MB_ENV] = '2048';
      expect(adoptApproxHeapCap()).toBe(2048);
      expect(process.env[APPROX_HEAP_MB_ENV]).toBe('2048');
    } finally {
      if (before === undefined) delete process.env[APPROX_HEAP_MB_ENV];
      else process.env[APPROX_HEAP_MB_ENV] = before;
    }
  });

  it('is ADDED to the Jelly tree budget, not maxed — the two peaks coexist', () => {
    // Jelly forks the interpreter and keeps solving while it runs, so at the
    // moment the interpreter sits at its cap Jelly is holding its own graph.
    // (Contrast the worker-vs-Jelly pair, which IS sequential and so is maxed.)
    const withApprox = { [HEAP_MB_ENV]: '8192', [APPROX_HEAP_MB_ENV]: '2048' };
    const without = { [HEAP_MB_ENV]: '8192' };
    expect(jellyMemoryBudgetBytes(withApprox)).toBeGreaterThan(jellyMemoryBudgetBytes(without));
    expect(jellyMemoryBudgetBytes(withApprox) - jellyMemoryBudgetBytes(without)).toBe(
      Math.round(2048 * 1.25 * 1024 * 1024),
    );
  });

  it('is NOT counted when unset — the default Jelly budget was measured WITH it', () => {
    expect(jellyMemoryBudgetBytes({ [HEAP_MB_ENV]: '8192' })).toBe(
      jellyMemoryBudgetBytes({ [HEAP_MB_ENV]: '8192', [APPROX_HEAP_MB_ENV]: 'nonsense' }),
    );
  });
});
