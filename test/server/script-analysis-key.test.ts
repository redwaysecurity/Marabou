import { describe, expect, it } from 'vitest';
import { scriptAnalysisKey } from '../../src/server/routes/analyze.js';
import type { VulnerableFunctionSpec } from '../../src/reachability/spec/schema.js';

/**
 * The server caches a scan's script analysis, which is probed for the spec set
 * of the request that built it. The key used to hold the NUMBER of specs: the
 * library changing during a scan without changing its size (a pattern edited, a
 * spec added and another removed, a project override, a specs sync) handed the
 * next package an analysis probed for other names (1.2.1).
 */
const spec = (advisoryId: string, apiPattern: string): VulnerableFunctionSpec => ({ advisoryId, aliases: [], package: 'lodash', versionRange: '*', apiPattern });

describe('scriptAnalysisKey', () => {
  const a = spec('A', 'call <lodash>.template');
  const b = spec('B', 'call <lodash>.merge');

  it('two spec sets of the same size have different keys', () => {
    const edited = spec('A', 'call <lodash>.zipObjectDeep'); // the same advisory, its pattern edited
    expect(scriptAnalysisKey('scan', [], [a, b])).not.toBe(scriptAnalysisKey('scan', [], [edited, b]));
    expect(scriptAnalysisKey('scan', [], [a])).not.toBe(scriptAnalysisKey('scan', [], [b]));
  });

  it('the same set has the same key in any order, so one scan still shares one analysis', () => {
    expect(scriptAnalysisKey('scan', ['start'], [a, b])).toBe(scriptAnalysisKey('scan', ['start'], [b, a]));
    expect(scriptAnalysisKey('scan', ['start'], [a, b])).toBe(scriptAnalysisKey('scan', ['start'], [{ ...a }, { ...b }]));
  });

  it('the scan and the runtime scripts still separate analyses', () => {
    expect(scriptAnalysisKey('scan-1', [], [a])).not.toBe(scriptAnalysisKey('scan-2', [], [a]));
    expect(scriptAnalysisKey('scan', ['start'], [a])).not.toBe(scriptAnalysisKey('scan', [], [a]));
  });
});
