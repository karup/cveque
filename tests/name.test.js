import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SITE = path.join(REPO, 'site');
const OLD = /CVE Prioritizer|CVE_Prioritizer/;

function walk(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) =>
    entry.isDirectory() ? walk(path.join(dir, entry.name)) : [path.join(dir, entry.name)]
  );
}

test('the old name lives only in the credit line and in the code that reads old files', () => {
  const files = walk(SITE).filter((f) => /\.(js|html|css|svg|txt|json)$/.test(f));
  assert.ok(files.length > 10, 'the walk finds the site files');
  const bad = [];
  for (const file of files) {
    const text = fs.readFileSync(file, 'utf8');
    text.split(/\r?\n/).forEach((line, i) => {
      if (!OLD.test(line)) return;
      // the credit line, the credit sentence of the how page (task 79), and
      // the code that still reads the old saved keys
      const allowed =
        line.includes('Built on') ||
        line.includes('CVE_Prioritizer by Mario Rojas Chinchilla') ||
        line.includes('OLD_PREFIX') ||
        line.includes("'cpv-");
      if (!allowed) bad.push(path.basename(file) + ':' + (i + 1) + ': ' + line.trim().slice(0, 60));
    });
  }
  assert.deepEqual(bad, [], 'the old name outside the credit:\n' + bad.join('\n'));
});

test('the page and the texts say CVEQue', () => {
  const html = fs.readFileSync(path.join(SITE, 'index.html'), 'utf8');
  assert.ok(html.includes('<title>CVEQue</title>'));
  assert.ok(html.includes('cveque-tile.svg'));
  assert.ok(html.includes('cveque-logo-light.svg'));
  assert.ok(html.includes('cveque-logo-dark.svg'));
  assert.ok(html.includes('cveque-icon-light.svg'));
  assert.ok(html.includes('cveque-icon-dark.svg'));
  assert.ok(html.includes('cveque-tile-32.png'));
  assert.ok(html.includes('cveque-tile-180.png'));
  assert.ok(html.includes('cveque-tile-512.png'));
  assert.ok(html.includes('Mario Rojas Chinchilla'));
  assert.ok(html.includes('CVE is a trademark of The MITRE Corporation.'));
  const pkg = JSON.parse(fs.readFileSync(path.join(REPO, 'package.json'), 'utf8'));
  assert.equal(pkg.name, 'cveque-view');
  const readme = fs.readFileSync(path.join(REPO, 'README.md'), 'utf8');
  assert.ok(readme.includes('CVEQue'));
  assert.ok(readme.includes('Mario Rojas Chinchilla'));
});