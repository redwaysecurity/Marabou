import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * A rich-text editor's user-authored content (react-draft-wysiwyg → draftjs-to-html)
 * rendered via dangerouslySetInnerHTML is stored XSS. The editor-HTML source must
 * reach the DOM sink and confirm (spec-less, via the built-in DOM-XSS check).
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/web-editor-xss-app',
);

describe('rich-text editor DOM-XSS (end-to-end with Jelly)', () => {
  it(
    'editor content (draftToHtml) reaching dangerouslySetInnerHTML is confirmed XSS',
    async () => {
      const report = await runReachability({ projectPath: fixture, specs: [], taint: true });

      const f = report.findings.find((x) => x.advisoryId === 'MARABOU-DOM-XSS');
      expect(f).toBeDefined();
      expect(f!.confirmed).toBe(true);
      expect(f!.taint?.status).toBe('reaches');
      expect(f!.taint?.sinks?.some((s) => s.label === 'dangerouslySetInnerHTML')).toBe(true);
    },
    120_000,
  );
});
