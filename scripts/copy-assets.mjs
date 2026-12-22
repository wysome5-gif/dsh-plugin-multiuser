import fs from 'node:fs';
import path from 'node:path';

const pairs = [
  ['src/host/db/schema.sql', 'dist/host/db/schema.sql'],
];

for (const [src, dst] of pairs) {
  if (!fs.existsSync(src)) continue;
  fs.mkdirSync(path.dirname(dst), { recursive: true });
  fs.copyFileSync(src, dst);
}
console.log('[copy-assets] Copied runtime assets.');
