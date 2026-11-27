/**
 * User-input SOURCE coverage measurement across a corpus of apps.
 *
 * For each app dir it runs the pure Babel source scan (`detectSources`, no Jelly,
 * no node_modules) and cross-references the detected sources against the input
 * IDIOMS the app actually uses (a raw-text grep). An idiom that appears but yields
 * zero sources in its taxonomy is flagged as a candidate GAP — the signal that
 * drives taxonomy work for Marabou as a STANDARD tool (breadth over per-app depth).
 *
 * Usage:  npx tsx scripts/measure-coverage.ts <appDir> [<appDir> ...]
 *         npm run measure:coverage -- /path/to/app1 /path/to/app2
 *
 * PLATFORM-AWARE: each idiom is tagged rn / web / both, and each app's platform(s)
 * are detected from its deps AND imports (an app can be BOTH — react-native-web /
 * a monorepo). It scans with every platform the app has and unions the sources, and
 * only flags a gap for an idiom whose platform the app actually targets — so an RN
 * idiom on a pure web app (or vice-versa) is no longer a false gap.
 *
 * A candidate gap is still DIRECTIONAL, not definitive: the idiom regex is coarse
 * (an `onChange` may be a non-input handler; a lib may re-export an idiom) — always
 * investigate before acting.
 */
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { detectSources } from '../src/reachability/taint/sources.js';
import type { Platform } from '../src/reachability/platform.js';

type IdiomPlatform = 'rn' | 'web' | 'both';
interface Idiom {
  name: string;
  rx: RegExp;
  tax: string[];
  platform: IdiomPlatform;
}

const IDIOMS: Idiom[] = [
  { name: 'RN text input', platform: 'rn', rx: /onChangeText|<TextInput|onValueChange/, tax: ['react-native:text-input'] },
  { name: 'RN route params', platform: 'rn', rx: /useRoute\(|route\.params|navigation\.getParam/, tax: ['react-native:route-params'] },
  { name: 'RN deep-link', platform: 'rn', rx: /Linking\.(addEventListener|getInitialURL|addListener)/, tax: ['react-native:deep-link', 'react-native:storage-linking'] },
  { name: 'RN push', platform: 'rn', rx: /messaging\(\)|onNotificationOpened|setBackgroundMessageHandler|addNotification/, tax: ['react-native:push'] },
  { name: 'RN WebView', platform: 'rn', rx: /react-native-webview|nativeEvent\.data/, tax: ['react-native:webview-message'] },
  { name: 'RN storage/clip', platform: 'rn', rx: /AsyncStorage|Clipboard\.getString|EncryptedStorage|SecureStore/, tax: ['react-native:storage-linking'] },
  { name: 'RN file picker', platform: 'rn', rx: /launchImageLibrary|launchCamera|DocumentPicker|documents\/picker|expo-image-picker|expo-document-picker|\bpickSingle\b/, tax: ['react-native:file-picker'] },
  { name: 'RN fs', platform: 'rn', rx: /react-native-fs|RNFS\./, tax: ['react-native:filesystem'] },
  { name: 'RN scanner', platform: 'rn', rx: /onBarCodeRead|onCodeScanned|BarCodeScanner/, tax: ['react-native:scanner'] },
  { name: 'Web DOM input', platform: 'web', rx: /onChange=|onInput=/, tax: ['web-client:dom-input'] },
  { name: 'Web file input', platform: 'web', rx: /type=["']file|FileReader|dataTransfer\.files/, tax: ['web-client:file-input'] },
  { name: 'Web router hook', platform: 'web', rx: /useSearchParams|useParams|useLocation|useRouter/, tax: ['web-client:url'] },
  { name: 'Web browser read', platform: 'web', rx: /location\.(search|hash|href)|document\.cookie|history\.state|window\.name/, tax: ['web-client:url', 'web-client:document', 'web-client:history'] },
  { name: 'Web postMessage', platform: 'web', rx: /addEventListener\(['"]message/, tax: ['web-client:message'] },
  { name: 'Web server req', platform: 'web', rx: /\breq\.(query|body|params|cookies|headers)|request\.(json|text|formData|nextUrl)|getServerSideProps/, tax: ['web-server:request'] },
  { name: 'Form libs', platform: 'web', rx: /handleSubmit|useForm\b|Formik|useFormik/, tax: ['web-client:form'] },
  // Require an ARGUMENT — `new FormData(formEl)` is user input; an empty
  // `new FormData()` populated with server data via `.append` is not a source.
  { name: 'Native form', platform: 'web', rx: /new FormData\([^)]/, tax: ['web-client:form'] },
];

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage', '.next']);
const RN_IMPORT = /from\s+['"](react-native|expo|@react-native)/;
const WEB_IMPORT = /from\s+['"](react-dom|next[/'"]|@remix-run|react-native-web|@sveltejs|express|fastify|koa|@hapi)/;

async function walk(d: string): Promise<string[]> {
  let out: string[] = [];
  let ents;
  try {
    ents = await fs.readdir(d, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of ents) {
    if (SKIP_DIRS.has(e.name)) continue;
    const p = path.join(d, e.name);
    if (e.isDirectory()) out = out.concat(await walk(p));
    else if (/\.(ts|tsx|js|jsx|mjs|cjs)$/.test(e.name) && !/\.d\.ts$/.test(e.name)) out.push(p);
  }
  return out;
}

const rnDep = (d: string) => d === 'react-native' || d === 'expo' || d.startsWith('@react-native') || d.startsWith('react-native-');
const webDep = (d: string) => d === 'react-dom' || d === 'next' || d === 'react-native-web' || d.startsWith('@remix-run') || d.startsWith('@sveltejs') || ['express', 'fastify', 'koa', '@hapi/hapi'].includes(d);

/** Which platform(s) an app targets. The ROOT package.json is authoritative (a
 *  mobile app's dev-tooling sub-package importing react-dom must NOT tag the whole
 *  app +web). Only when the root is framework-agnostic (a bare monorepo root) do we
 *  fall back to imports across files — that catches monorepos of mixed example apps.
 *  Cross-platform (react-native-web in the root) legitimately yields BOTH. */
async function detectPlatforms(dir: string, texts: string[]): Promise<Set<Platform>> {
  let rootDeps: string[] = [];
  try {
    const pj = JSON.parse(await fs.readFile(path.join(dir, 'package.json'), 'utf8'));
    rootDeps = Object.keys({ ...pj.dependencies, ...pj.devDependencies, ...pj.peerDependencies });
  } catch {
    /* no root package.json */
  }
  const out = new Set<Platform>();
  if (rootDeps.some(rnDep)) out.add('react-native');
  if (rootDeps.some(webDep)) out.add('web');
  if (out.size > 0) return out; // root is authoritative
  // Framework-agnostic root (e.g. a monorepo) → fall back to imports.
  if (texts.some((t) => RN_IMPORT.test(t))) out.add('react-native');
  if (texts.some((t) => WEB_IMPORT.test(t))) out.add('web');
  if (out.size === 0) out.add('web'); // default (plain JS / no framework markers)
  return out;
}

async function main(): Promise<void> {
  const apps = process.argv.slice(2);
  if (apps.length === 0) {
    console.error('usage: npx tsx scripts/measure-coverage.ts <appDir> [<appDir> ...]');
    process.exit(2);
  }
  for (const app of apps) {
    const name = path.basename(app.replace(/\/$/, ''));
    const files = await walk(app);
    if (files.length === 0) {
      console.log(`\n### ${name} — NO SOURCE FILES`);
      continue;
    }
    const texts = await Promise.all(files.map((f) => fs.readFile(f, 'utf8').catch(() => '')));
    const platforms = await detectPlatforms(app, texts);

    // Scan with EVERY platform the app targets; union the hits (a cross-platform app
    // has both RN and web sources).
    const byTax: Record<string, number> = {};
    let skipped = 0;
    for (const platform of platforms) {
      const { hits, skippedFiles } = await detectSources(files, { platform });
      skipped = Math.max(skipped, skippedFiles.length);
      for (const h of hits) byTax[h.taxonomy] = (byTax[h.taxonomy] || 0) + 1;
    }
    const total = Object.values(byTax).reduce((s, v) => s + v, 0);

    const idiomFiles = Object.fromEntries(IDIOMS.map((i) => [i.name, 0]));
    for (const t of texts) for (const i of IDIOMS) if (i.rx.test(t)) idiomFiles[i.name]!++;

    const plat = [...platforms].join('+');
    console.log(`\n### ${name}  [${plat}]  files=${files.length}  sources=${total}  skipped=${skipped}`);
    if (Object.keys(byTax).length)
      console.log('  detected:', Object.entries(byTax).sort((a, b) => b[1] - a[1]).map(([k, v]) => `${k}=${v}`).join('  '));

    // A gap is only relevant if the idiom's platform is one the app actually targets.
    const targets = (ip: IdiomPlatform) => ip === 'both' || (ip === 'rn' ? platforms.has('react-native') : platforms.has('web'));
    const gaps: string[] = [];
    for (const i of IDIOMS) {
      if (!targets(i.platform)) continue;
      const detected = i.tax.reduce((s, tx) => s + (byTax[tx] || 0), 0);
      if (idiomFiles[i.name]! > 0 && detected === 0) gaps.push(`${i.name} (in ${idiomFiles[i.name]} files, 0 detected)`);
    }
    console.log(gaps.length ? `  ⚠ GAP candidates: ${gaps.join('  |  ')}` : '  ✓ no idiom→taxonomy gaps');
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
