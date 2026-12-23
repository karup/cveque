// Task 53: the words say what is true now. The page works everything out in
// the browser and loads only public data files, so no text of site/ and no
// line of README.md may hold the old sentences of the server model. Comments
// that explain history do not need to exist: they were removed.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SITE = path.join(REPO, 'site');

const OLD_SENTENCES = ['sent to the server', 'are sent', '/api/v1'];

// Every text file of the page: the modules, the page itself, the stylesheet,
// the license text and the vector icons. The binaries (png, woff2) hold no
// text and are left out.
function textFiles(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) out.push(...textFiles(full));
    else if (/\.(js|html|css|txt|svg)$/.test(name)) out.push(full);
  }
  return out;
}

test('no text of site/ holds the old sentences', () => {
  const bad = [];
  for (const file of textFiles(SITE)) {
    const text = readFileSync(file, 'utf8');
    text.split('\n').forEach((line, i) => {
      for (const phrase of OLD_SENTENCES) {
        if (line.includes(phrase)) {
          bad.push(path.relative(REPO, file) + ':' + (i + 1) + ' "' + phrase + '"');
        }
      }
    });
  }
  assert.deepEqual(bad, [], 'old sentences found: ' + bad.join(', '));
});

test('README.md holds no old sentence', () => {
  const text = readFileSync(path.join(REPO, 'README.md'), 'utf8');
  const bad = OLD_SENTENCES.filter((phrase) => text.includes(phrase));
  assert.deepEqual(bad, [], 'old sentences found in README.md: ' + bad.join(', '));
});