import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { search, whyOf } from '../site/env/search.js';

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

test('whyOf names the field that found an entry, and is quiet on the name', () => {
  const firewall = {
    id: 'firewall',
    name: 'Firewall',
    aliases: ['packet-filter', 'security-group'],
    tags: ['perimeter'],
    role: 'guard',
  };
  // the name carries it: no note needed
  assert.equal(whyOf(firewall, 'Firewall'), null);
  assert.equal(whyOf(firewall, 'fire'), null, 'the beginning of the name is the name');
  // an alias, a tag, the role: each is the reason
  assert.equal(whyOf(firewall, 'packet-filter'), 'packet-filter');
  assert.equal(whyOf(firewall, 'perimeter'), 'perimeter');
  assert.equal(whyOf(firewall, 'guard'), 'guard');
  // brackets in the name are names of their own
  const signin = { id: 'signin', name: 'Sign-in (IAM)', aliases: ['idp'], tags: [] };
  assert.equal(whyOf(signin, 'iam'), null);
  assert.equal(whyOf(signin, 'idp'), 'idp');
  // nothing matches: nothing to say
  assert.equal(whyOf(firewall, 'zzzz'), null);
});