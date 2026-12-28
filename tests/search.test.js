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

// The order of a release: `order` is its age in the data, 1 the NEWEST
// (Windows 11 26H2 is 1, Windows 10 22H2 is 7, Windows 10 1607 is 13), so the
// lower order stands first; an entry without an order stands after those with
// one.
test('the newest release stands first: the lower order first', () => {
  const ids = (word) => search(ALL, word).map((e) => e.id);
  // "windows 10" gives the newer builds first, the build of 2016 last
  assert.deepEqual(ids('windows 10'), [
    'windows_10_22h2',
    'windows_10_21h2',
    'windows_10_1809',
    'windows_10_1607',
  ]);
  // "windows 11" leads with the newest: 26H2
  assert.equal(ids('windows 11')[0], 'windows_11_26h2');
  // "windows server" leads with 2025, and the kind Windows, which carries no
  // order of its own, stands after the products that do
  assert.deepEqual(ids('windows server'), [
    'windows_server_2025',
    'windows_server_2022',
    'windows_server_2019',
    'windows_server_2016',
    'windows_server_2012',
    'windows',
  ]);
  // "windows" still gives the kind Windows first
  assert.equal(ids('windows')[0], 'windows');
  // the rule at one rank: an entry without an order stands after those with
  // one, whatever their numbers
  const byOrder = search(
    [
      { id: 'no-order', name: 'Test thing', order: 0, product: true },
      { id: 'older', name: 'Test thing', order: 9, product: true },
      { id: 'newer', name: 'Test thing', order: 1, product: true },
    ],
    'test thing'
  );
  assert.deepEqual(
    byOrder.map((e) => e.id),
    ['newer', 'older', 'no-order']
  );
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