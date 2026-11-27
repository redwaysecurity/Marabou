import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runReachability } from '../../src/reachability/index.js';

/**
 * Built-in spec-less RN sinks: the WebView bridge payload reaches a WebView
 * JS-injection (`injectJavaScript`) and an untrusted URL open (`Linking.openURL`).
 * No applicable CVE spec — both must surface as synthetic confirmed findings.
 */
const fixture = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../fixtures/rn-builtin-sinks',
);

describe('built-in RN sinks (end-to-end with Jelly)', () => {
  it(
    'user input reaches WebView-injection and URL-open sinks (spec-less)',
    async () => {
      const report = await runReachability({
        projectPath: fixture,
        specsPath: path.join(fixture, 'spec.yaml'),
        taint: true,
        platform: 'react-native',
      });
      const inject = report.findings.find((f) => f.advisoryId === 'MARABOU-RN-WEBVIEW-INJECT');
      const openUrl = report.findings.find((f) => f.advisoryId === 'MARABOU-RN-OPEN-URL');
      expect(inject).toBeDefined();
      expect(inject!.confirmed).toBe(true);
      expect(inject!.taint?.status).toBe('reaches');
      expect(openUrl).toBeDefined();
      expect(openUrl!.confirmed).toBe(true);
    },
    120_000,
  );
});
