import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  WAYS,
  PLACES,
  wayIdOf,
  placeIdOf,
  buildLevels,
  filterItems,
  outsideOf,
} from '../site/latest/levels-model.js';

const MOCK = new URL('../mock/', import.meta.url);

function overview(period) {
  return JSON.parse(readFileSync(new URL('overview-' + period + '.json', MOCK), 'utf8'));
}

test('a way is one the data names, or "Not known"', () => {
  assert.equal(wayIdOf({ way: 'direct' }), 'direct');
  assert.equal(wayIdOf({ way: 'in' }), 'in');
  assert.equal(wayIdOf({ way: 'zzz' }), 'none', 'a made-up way is Not known');
  assert.equal(wayIdOf({ way: null }), 'none');
  assert.equal(wayIdOf({}), 'none');
  assert.equal(wayIdOf(null), 'none');
});

test('a place is the one that names the kind, or "Other software"', () => {
  assert.equal(placeIdOf({ kind: 'edge' }), 'firewall');
  assert.equal(placeIdOf({ kind: 'cms' }), 'web');
  assert.equal(placeIdOf({ kind: 'lib-frame' }), 'web');
  assert.equal(placeIdOf({ kind: 'mail' }), 'mail');
  assert.equal(placeIdOf({ kind: 'device' }), 'devices');
  assert.equal(placeIdOf({ kind: 'lib-data' }), 'business');
  assert.equal(placeIdOf({ kind: 'backup' }), 'backup');
  assert.equal(placeIdOf({ kind: 'zzz' }), 'other', 'a made-up kind is Other software');
  assert.equal(placeIdOf({ kind: null }), 'other');
  assert.equal(placeIdOf({ kind: 'lib-parse' }), 'other', 'a library no place names is Other software');
  assert.equal(placeIdOf({}), 'other');
});

test('every row of the four mock overviews lands on one way and one place', () => {
  const wayIds = new Set(WAYS.map((w) => w.id));
  const placeIds = new Set(PLACES.map((p) => p.id));
  for (const period of ['day', 'week', 'month', 'year']) {
    const first = overview(period).first;
    assert.ok(first.length > 0, period + ' has rows');
    const levels = buildLevels(first);
    assert.equal(levels.items.length, first.length);
    for (const it of levels.items) {
      assert.ok(wayIds.has(it.way), period + ' row ' + it.i + ' way ' + it.way);
      assert.ok(placeIds.has(it.place), period + ' row ' + it.i + ' place ' + it.place);
    }
    // the counts add up to the number of rows, for ways and places alike
    assert.equal(levels.ways.reduce((a, w) => a + w.n, 0), first.length);
    assert.equal(levels.places.reduce((a, p) => a + p.n, 0), first.length);
  }
});

test('the ways and places that hold a CVE are shown, in their order', () => {
  const levels = buildLevels([
    { cve: 'a', way: 'direct', kind: 'edge' },
    { cve: 'b', way: 'direct', kind: 'mail' },
    { cve: 'c', way: 'in', kind: 'server' },
  ]);
  assert.deepEqual(levels.ways.map((w) => w.id), ['direct', 'in']);
  assert.deepEqual(levels.ways.map((w) => w.n), [2, 1]);
  assert.deepEqual(levels.places.map((p) => p.id), ['firewall', 'mail', 'servers']);
  // an empty answer holds nothing
  const empty = buildLevels([]);
  assert.deepEqual(empty.ways, []);
  assert.deepEqual(empty.places, []);
  assert.deepEqual(empty.links, []);
});

test('the links carry their number, and the outside leads the right way', () => {
  const levels = buildLevels([
    { cve: 'a', way: 'direct', kind: 'edge' },
    { cve: 'b', way: 'direct', kind: 'edge' },
    { cve: 'c', way: 'in', kind: 'server' },
  ]);
  const link = (a, b) => levels.links.find((l) => l.a === a && l.b === b);
  assert.equal(link('net', 'wdirect').n, 2, 'Internet leads the two direct rows');
  assert.equal(link('ins', 'win').n, 1, 'Someone inside leads the on-the-machine row');
  assert.equal(link('wdirect', 'pfirewall').n, 2);
  assert.equal(link('win', 'pservers').n, 1);
  assert.equal(link('net', 'win'), undefined, 'Internet never leads `in`');
  assert.equal(link('ins', 'wdirect'), undefined, 'Someone inside never leads a non-`in` way');
  for (const it of levels.items) {
    assert.equal(outsideOf(it), it.way === 'in' ? 'ins' : 'net');
  }
});

test('the filter keeps one way or one place, in rank order', () => {
  const levels = buildLevels([
    { cve: 'a', way: 'direct', kind: 'edge' },
    { cve: 'b', way: 'account', kind: 'mail' },
    { cve: 'c', way: 'direct', kind: 'mail' },
  ]);
  assert.deepEqual(filterItems(levels.items, null).map((it) => it.row.cve), ['a', 'b', 'c']);
  assert.deepEqual(filterItems(levels.items, { kind: 'way', value: 'direct' }).map((it) => it.row.cve), ['a', 'c']);
  assert.deepEqual(filterItems(levels.items, { kind: 'place', value: 'mail' }).map((it) => it.row.cve), ['b', 'c']);
  assert.deepEqual(filterItems(levels.items, { kind: 'way', value: 'nope' }), []);
});
test('the rows of tiles hold every tile, never more than fit, and stand like bricks', async () => {
  const { bricks } = await import('../site/latest/levels.js');
  assert.deepEqual(bricks(0, 4), []);
  assert.deepEqual(bricks(4, 4), [4]);
  assert.deepEqual(bricks(7, 4), [4, 3]);
  assert.deepEqual(bricks(11, 7), [6, 5]);
  assert.deepEqual(bricks(11, 4), [4, 3, 4]);
  for (let most = 2; most <= 9; most++) {
    for (let n = 1; n <= 20; n++) {
      const rows = bricks(n, most);
      assert.equal(rows.reduce((a, b) => a + b, 0), n);
      assert.ok(rows.every((r) => r > 0 && r <= most), n + ' in ' + most + ': ' + rows);
    }
  }
});
