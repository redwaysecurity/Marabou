#!/usr/bin/env node
/**
 * Recall-gate harness for the taint-backend viability spike.
 *
 * For each app, runs the full reachability pipeline WITH taint and emits a stable,
 * sorted "reaches fingerprint" — the recall-relevant cut used to compare a
 * candidate taint backend against the Jelly baseline. The accuracy rule is:
 * a backend may ADD reaches (a recall win, to be verified) but must never DROP one
 * present in the baseline. Diff two runs' fingerprints to check that.
 *
 * Usage:
 *   node scripts/measure-reaches.mjs <app...>
 *   MEASURE_OUT=/tmp/base MARABOU_TAINT_BACKEND=jelly node scripts/measure-reaches.mjs /tmp/corpus/*
 *   SPECS=./examples node scripts/measure-reaches.mjs /path/to/app
 *
 * Env:
 *   SPECS         specs file/dir (default: <repo>/examples)
 *   MEASURE_OUT   dir to write per-app `<name>.reaches.json` fingerprints (for diffing)
 *   (MARABOU_TAINT_BACKEND is read by the engine once the adapter lands)
 *
 * Output: one summary line per app on stdout; fingerprint files under MEASURE_OUT.
 */
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { mkdirSync, writeFileSync } from 'node:fs';
import { runReachability } from '../dist/reachability/index.js';

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SPECS = process.env.SPECS ?? path.join(repo, 'examples');
const OUT = process.env.MEASURE_OUT;
if (OUT) mkdirSync(OUT, { recursive: true });

const apps = process.argv.slice(2);
if (apps.length === 0) {
  console.error('usage: measure-reaches.mjs <app...>');
  process.exit(2);
}

for (const app of apps) {
  const name = app.replace(/\/+$/, '').split('/').pop();
  try {
    const r = await runReachability({ projectPath: app, specsPath: SPECS, taint: true });
    // The recall-relevant fingerprint: every finding that reaches OR is confirmed,
    // keyed stably so two backends' outputs diff cleanly.
    const fp = r.findings
      .filter((f) => f.taint?.status === 'reaches' || f.confirmed)
      .map((f) => ({
        package: f.package,
        advisoryId: f.advisoryId,
        verdict: f.verdict,
        status: f.taint?.status ?? null,
        confirmed: !!f.confirmed,
        sinks: f.taint?.sinks?.length ?? 0,
      }))
      .sort((a, b) => (a.package + a.advisoryId).localeCompare(b.package + b.advisoryId));
    const reaches = r.findings.filter((f) => f.taint?.status === 'reaches').length;
    console.log(
      `${name}: findings=${r.findings.length} reaches=${reaches} confirmed=${r.confirmedCount} ` +
        `unresolved=${r.taint?.sourcesUnresolved ?? 0} filesSkipped=${r.taint?.filesSkipped ?? 0}`,
    );
    if (OUT) writeFileSync(path.join(OUT, `${name}.reaches.json`), JSON.stringify(fp, null, 1));
  } catch (e) {
    console.log(`${name}: ERROR ${String(e.message).split('\n')[0]}`);
    if (OUT) writeFileSync(path.join(OUT, `${name}.reaches.json`), JSON.stringify({ error: String(e.message) }, null, 1));
  }
}
