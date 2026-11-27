import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * Web file input, MODERN Promise idiom — `file.arrayBuffer().then(buf => …)`.
 *
 * The FileReader fixture (`web-file-input`) covers the callback-based
 * `reader.onload`/`reader.result` shape. This one covers the shape the OSS corpus
 * actually uses (xlsx/image-size uploaders): `event.target.files[0]` read with
 * `file.arrayBuffer()`, whose promised buffer must reach `XLSX.read`. Two gaps had
 * to close for it: (1) the source is the FILE `files[0]`, not the FileList `files`
 * — seeding the list does not propagate through the element read; (2) Jelly does
 * not model the reader as returning a promise, so the receiver's taint is bridged
 * straight to the `.then` callback's parameter.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/web-file-arraybuffer',
);

describe('web file-input arrayBuffer taint (end-to-end with Jelly)', () => {
  it(
    'file.arrayBuffer().then(buffer) reaches XLSX.read',
    async () => {
      const report = await runReachability({
        projectPath: fixture,
        specsPath: path.join(fixture, 'spec.yaml'),
        taint: true,
        platform: 'web',
      });
      const f = report.findings.find((x) => x.package === 'xlsx');
      expect(f).toBeDefined();
      expect(['reachable', 'used-in-app']).toContain(f!.verdict);
      expect(f!.taint?.status).toBe('reaches');
      expect(f!.confirmed).toBe(true);
      expect((f!.taint?.sources ?? []).join(' ')).toMatch(/file/i);
    },
    120_000,
  );
});
