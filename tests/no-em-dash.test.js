import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SITE = path.join(REPO, 'site');

function files(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) out.push(...files(full));
    else if (/\.(js|html|css)$/.test(name)) out.push(full);
  }
  return out;
}

test('no long dash anywhere in the page texts of site/', () => {
  const bad = [];
  for (const file of files(SITE)) {
    const text = readFileSync(file, 'utf8');
    const lines = text.split('\n');
    lines.forEach((line, i) => {
      if (line.includes('—')) bad.push(path.relative(REPO, file) + ':' + (i + 1));
    });
  }
  assert.deepEqual(bad, [], 'em dashes found: ' + bad.join(', '));
});