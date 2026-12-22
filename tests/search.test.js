import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { search } from '../site/env/search.js';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const entities = JSON.parse(readFileSync(path.join(REPO, 'mock', 'entities.json'), 'utf8'));
const cases = JSON.parse(readFileSync(path.join(REPO, 'mock', 'search_cases.json'), 'utf8')).cases;

function entries() {
  const out = [];
  for (const e of entities.entities) {
    out.push({ id: e.id, name: e.name, aliases: e.aliases || [], tags: e.tags || [], order: e.order ?? 0, product: false });
  }
  for (const p of entities.products) {
    out.push({ id: p.id, name: p.name, aliases: p.aliases || [], tags: p.tags || [], order: p.order ?? 0, product: true });
  }
  return out;
}

const ALL = entries();

test('every case of the search file finds what it should', () => {
  const badFirst = [];
  const badAny = [];
  for (const c of cases) {
    const got = search(ALL, c.word).map((e) => e.id);
    if (c.first != null && got[0] !== c.first) {
      badFirst.push(c.word + ' -> ' + got[0] + ' (want ' + c.first + ')');
    }
    if (c.any) {
      const first8 = got.slice(0, 8);
      for (const id of c.any) {
        if (!first8.includes(id)) badAny.push(c.word + ' missing ' + id);
      }
    }
  }
  assert.deepEqual(badFirst, [], 'first mismatches: ' + badFirst.join('; '));
  assert.deepEqual(badAny, [], 'any mismatches: ' + badAny.join('; '));
});