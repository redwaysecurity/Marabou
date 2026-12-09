import { fileURLToPath } from 'node:url';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * REGRESSION: no report field carries an absolute path of the analysis machine.
 *
 * The one exception is `project` — the root that was analysed, which every other
 * path is relative to. Everything else (entry points, targets, evidence, code
 * contexts, taint sinks and paths, flow-graph nodes) must be relative; a file in
 * a sibling workspace member is written `workspace:<path from the workspace root>`.
 */
const fixtures = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../fixtures');

function absoluteFields(value: unknown, needles: string[], at = '', out: string[] = []): string[] {
  if (typeof value === 'string') {
    if (needles.some((n) => value.includes(n)) || /^(\/|[A-Za-z]:\\)/.test(value)) out.push(`${at} = ${value.slice(0, 120)}`);
  } else if (Array.isArray(value)) value.forEach((v, i) => absoluteFields(v, needles, `${at}[${i}]`, out));
  else if (value && typeof value === 'object')
    for (const [k, v] of Object.entries(value)) {
      if (k === 'lines' || k === 'text') continue; // source text, not a path
      absoluteFields(v, needles, at ? `${at}.${k}` : k, out);
    }
  return out;
}

const needles = [fixtures, os.homedir(), os.tmpdir()];

describe('no absolute path in a report', () => {
  it('a workspace member project (sink in a sibling member), with the flow graph', async () => {
    const root = path.join(fixtures, 'web-workspace-member');
    const project = path.join(root, 'packages/web');
    const report = await runReachability({
      projectPath: project,
      specsPath: path.join(root, 'spec.yaml'),
      platform: 'web',
      entryPoints: [path.join(project, 'src/main.js')],
      includePackages: ['lodash'],
      taint: true,
      flowGraph: true,
    });
    const { project: _root, ...rest } = report;
    expect(report.findings[0]?.taint?.status).toBe('reaches');
    expect(absoluteFields(rest, needles)).toEqual([]);
    expect(report.entryPoints).toEqual(['src/main.js']);
    expect(report.findings[0]?.taint?.sinks?.[0]?.file).toBe('workspace:packages/render-lib/index.js');
    expect(JSON.stringify(report.flowGraph ?? {})).toContain('workspace:packages/render-lib/index.js');
  }, 180_000);

  it('an ordinary project', async () => {
    const project = path.join(fixtures, 'web-storage-source');
    const report = await runReachability({
      projectPath: project,
      specsPath: path.join(project, 'spec.yaml'),
      platform: 'web',
      entryPoints: [path.join(project, 'src/direct.js')],
      taint: true,
      flowGraph: true,
    });
    const { project: _root, ...rest } = report;
    expect(report.findings[0]?.taint?.status).toBe('reaches');
    expect(absoluteFields(rest, needles)).toEqual([]);
    expect(report.entryPoints).toEqual(['src/direct.js']);
  }, 180_000);
});
