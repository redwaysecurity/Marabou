import { fileURLToPath } from 'node:url';
import { promises as fs } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { runJellyInProcess } from '../../src/reachability/jelly/in-process.js';
import { buildFlowGraph } from '../../src/reachability/taint/engine.js';
import {
  buildDataflowFlowGraph,
  loadDataFlowArtifact,
} from '../../src/reachability/taint/backends/jelly-dataflow.js';

/**
 * The value-flow ARTIFACT consumer (`--taint-strategy shared-dataflow`).
 *
 * Its whole claim is that reading Jelly's serialized value flow reproduces the
 * graph Jelly holds live — so the honest test compares the two, and compares them
 * from ONE solve. Comparing end results instead (verdicts, confirmed counts) is
 * what a fallback hides: if the artifact were missing, the taint pass silently
 * solves its own graph and every verdict still matches on a small fixture. That
 * false pass happened once already, before `taint.backend` existed.
 *
 * The strategy itself cannot be driven from vitest — the orchestrator forks a TS
 * module and vitest supplies no loader for the child — so it is validated through
 * the built CLI and the corpus run. What IS testable, and
 * is the fragile part, is this: the artifact's schema, and the re-attachment of
 * variables to AST nodes, which depends on Jelly's own parse-and-desugar.
 */
const here = path.dirname(fileURLToPath(import.meta.url));
const fixture = path.resolve(here, '../../fixtures/taint-transitive');

let workdir: string | undefined;
afterAll(async () => {
  if (workdir) await fs.rm(workdir, { recursive: true, force: true }).catch(() => {});
});

describe('dataflow artifact consumer', () => {
  it(
    'rebuilds the same value-flow graph the live fixpoint holds',
    async () => {
      workdir = await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-df-test-'));
      const artifactPath = path.join(workdir, 'dataflow.json');

      // ONE solve, two outputs: the retained FragmentState and the serialized
      // graph. Any difference between the two graphs is therefore the artifact
      // round trip, never a difference in what was analyzed.
      const jelly = await runJellyInProcess({
        projectPath: fixture,
        entryFiles: [path.join(fixture, 'src/server.js')],
        vulnFile: [],
        dataflowJsonPath: artifactPath,
      });

      const live = buildFlowGraph(jelly.fragmentState);
      const artifact = loadDataFlowArtifact(artifactPath);
      const { graph: fromFile, stats } = buildDataflowFlowGraph(artifact);

      // A graph of the right SIZE built from nothing real would still pass a
      // count check, so assert the anchoring too: every file read, and variables
      // actually bound to parsed AST nodes.
      expect(stats.filesMissing).toBe(0);
      expect(stats.nodesAttached).toBeGreaterThan(0);

      expect(fromFile.allVars.length).toBe(live.allVars.length);
      const edgeCount = (g: { fwd: Map<number, Set<unknown>> }): number =>
        [...g.fwd.values()].reduce((n, s) => n + s.size, 0);
      expect(edgeCount(fromFile)).toBe(edgeCount(live));
      // `byNode` is what every source and sink lookup goes through — a graph with
      // matching counts but an empty locator index would find nothing.
      expect(fromFile.byNode.size).toBeGreaterThan(0);
    },
    240_000,
  );

  it(
    'refuses an artifact older than the schema it understands',
    async () => {
      // The consumer reads spans and node types the exporter must agree on; a v1
      // file predates `basedir`, so silently accepting it would resolve every path
      // against the wrong root and yield an empty, all-unresolved graph.
      workdir ??= await fs.mkdtemp(path.join(os.tmpdir(), 'marabou-df-test-'));
      const stale = path.join(workdir, 'stale.json');
      await fs.writeFile(
        stale,
        JSON.stringify({ version: 1, files: [], variables: [], subset: [], pointsTo: [], redirections: [] }),
        'utf8',
      );
      expect(() => loadDataFlowArtifact(stale)).toThrow(/too old/);
    },
    30_000,
  );
});
