// No local path of our machines stands in the repo (task 8): a drive path in
// a comment or a document names where a person works, and it means nothing to
// anyone else. The walk looks for drive paths in every text file of the repo
// (.git and node_modules aside, and the packed or picture files that are not
// text); the fix is to write <export folder> or another plain name instead.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

// The files that are not text: pictures, packed sets, fonts.
const BINARY = /\.(png|jpe?g|gif|webp|ico|gz|woff2?|zip)$/i;

// A drive path: a letter, a colon, a slash or backslash, then a segment and
// another separator, so a Windows path with one or more folders matches. The
// look-behind keeps URLs and host:port out: the letter before the colon must
// not be a letter or a digit.
const DRIVE_PATH_RE = /(?<![A-Za-z0-9])[A-Za-z]:[\\/][^\\/:*?"<>|\r\n\t]+[\\/]/;

function files(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    if (name === '.git' || name === 'node_modules') continue;
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) out.push(...files(full));
    else out.push(full);
  }
  return out;
}

test('no drive path of a local machine stands in the repo', () => {
  const bad = [];
  for (const file of files(REPO)) {
    if (BINARY.test(file)) continue;
    let text;
    try {
      text = readFileSync(file, 'utf8');
    } catch {
      continue; // a file that cannot be read is not a path problem
    }
    const lines = text.split('\n');
    lines.forEach((line, i) => {
      if (DRIVE_PATH_RE.test(line)) {
        bad.push(path.relative(REPO, file) + ':' + (i + 1));
      }
    });
  }
  assert.deepEqual(bad, [], 'drive paths found: ' + bad.join(', '));
});
