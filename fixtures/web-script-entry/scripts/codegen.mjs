// A code generator that never loads postcss.
import fs from 'node:fs';

fs.writeFileSync(process.argv[3] ?? 'out.js', 'export const generated = true;\n');
