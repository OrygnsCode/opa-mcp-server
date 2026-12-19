#!/usr/bin/env node
/**
 * Remove compiler output whose source is gone: tsc writes dist/ over itself
 * and never deletes, so a module removed from src/ stayed in dist/ and was
 * packed into the next npm package. Only orphans are removed, never a
 * current file, because the integration tests rebuild dist/ while other
 * test files are running the server from it.
 *
 *   node scripts/prune-dist.mjs        (run by `npm run build`)
 */
import { existsSync, readdirSync, rmdirSync, statSync, unlinkSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const dist = join(root, 'dist');
const src = join(root, 'src');

// dist/a/b.js, b.js.map, b.d.ts and b.d.ts.map all come from src/a/b.ts.
const OUTPUT = /^(.*)\.(?:js|js\.map|d\.ts|d\.ts\.map)$/;

let removed = 0;

/** Prune `dir`; true when it is left empty. */
function prune(dir) {
  let empty = true;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (prune(full)) {
        rmdirSync(full);
      } else {
        empty = false;
      }
      continue;
    }
    const m = OUTPUT.exec(entry.name);
    const stem = m ? m[1] : undefined;
    const source = stem === undefined ? undefined : join(src, relative(dist, dir), `${stem}.ts`);
    // Test files are excluded from the build, so output for one is stale too.
    const orphan =
      source === undefined || !existsSync(source) || /\.(?:test|spec)$/.test(stem ?? '');
    if (orphan && m) {
      unlinkSync(full);
      removed++;
    } else {
      empty = false;
    }
  }
  return empty;
}

if (existsSync(dist) && statSync(dist).isDirectory()) {
  prune(dist);
  if (removed > 0) console.log(`prune-dist: removed ${removed} stale file(s)`);
}
