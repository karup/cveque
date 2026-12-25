import test from 'node:test';
import assert from 'node:assert/strict';
import {
  NOT_MINE_KEY,
  MAX_ENTRIES,
  MAX_NAME,
  cleanEntry,
  readList,
  writeList,
  rowBelongs,
  hideText,
  lineText,
  createNotMine,
} from '../site/env/not-mine.js';

// A storage that holds its own keys and can break on purpose.
function fakeStorage(initial = {}) {
  const map = new Map(Object.entries(initial));
  return {
    getItem: (key) => (map.has(key) ? map.get(key) : null),
    setItem: (key, value) => map.set(key, String(value)),
    removeItem: (key) => map.delete(key),
    map,
  };
}

// The ids of one entity product, as the environment data knows them.
const NGINX_IDS = ['f5:nginx', 'f5:nginx_open_source'];
const idsOf = (id) => (NGINX_IDS.includes(id) ? NGINX_IDS : null);

const PHP = { product: 'php:php', name: 'PHP' };
const DRUPAL = { product: 'drupal:drupal', name: 'Drupal Core' };

test('belongs: the same product id', () => {
  const list = createNotMine({ storage: fakeStorage() });
  list.add(PHP);
  assert.equal(list.belongs({ product: 'php:php', name: 'PHP' }), true);
  assert.equal(list.belongs({ product: 'drupal:drupal', name: 'Drupal Core' }), false);
});

test('belongs: the same name when either side has no id', () => {
  const byName = createNotMine({ storage: fakeStorage() });
  byName.add({ product: null, name: 'PHP' });
  // the row has an id the list does not hold, but the name is the same
  assert.equal(byName.belongs({ product: 'php:php', name: 'PHP' }), true);
  assert.equal(byName.belongs({ product: 'php:php', name: 'php' }), true);
  assert.equal(byName.belongs({ product: 'drupal:drupal', name: 'Drupal Core' }), false);
  // the entry has no id and the row has none either: the name decides
  const noIds = createNotMine({ storage: fakeStorage() });
  noIds.add({ product: null, name: 'Firewall' });
  assert.equal(noIds.belongs({ product: null, name: 'firewall' }), true);
  assert.equal(noIds.belongs({ product: null, name: null }), false);
});

test('belongs: an entity product knows several ids and all of them count', () => {
  const list = createNotMine({ storage: fakeStorage(), idsOf });
  list.add({ product: 'f5:nginx', name: 'nginx' });
  assert.equal(list.belongs({ product: 'f5:nginx', name: 'nginx' }), true);
  assert.equal(list.belongs({ product: 'f5:nginx_open_source', name: 'nginx' }), true);
  // the other way round too: the row carries one id, the list the other
  const other = createNotMine({ storage: fakeStorage(), idsOf });
  other.add({ product: 'f5:nginx_open_source', name: 'nginx' });
  assert.equal(other.belongs({ product: 'f5:nginx', name: 'nginx' }), true);
  // a name of the same family but another product is no match
  assert.equal(list.belongs({ product: 'f5:nginx_ingress', name: 'nginx ingress' }), false);
});

test('belongs: never a part of a name', () => {
  const list = createNotMine({ storage: fakeStorage() });
  list.add({ product: 'php:php', name: 'PHP' });
  assert.equal(list.belongs({ product: 'phpmyadmin:phpmyadmin', name: 'phpMyAdmin' }), false);
  assert.equal(list.belongs({ product: null, name: 'phpMyAdmin' }), false);
  assert.equal(list.belongs({ product: null, name: 'PHP-FPM' }), false);
  // and the same the other way: hiding phpMyAdmin does not hide PHP
  const admin = createNotMine({ storage: fakeStorage() });
  admin.add({ product: 'phpmyadmin:phpmyadmin', name: 'phpMyAdmin' });
  assert.equal(admin.belongs({ product: 'php:php', name: 'PHP' }), false);
});

test('belongs: a row without a product and without a name belongs to nothing', () => {
  const list = createNotMine({ storage: fakeStorage() });
  list.add(PHP);
  assert.equal(list.belongs({ product: null, name: null }), false);
  assert.equal(list.belongs(null), false);
  const empty = createNotMine({ storage: fakeStorage() });
  assert.equal(empty.belongs({ product: 'php:php', name: 'PHP' }), false);
});

test('split: shown, hidden and the attacked among the hidden', () => {
  const list = createNotMine({ storage: fakeStorage() });
  list.add(PHP);
  const rows = [
    { cve: 'A', product: 'php:php', name: 'PHP', priority: 'P1+' },
    { cve: 'B', product: 'drupal:drupal', name: 'Drupal Core', priority: 'P1+' },
    { cve: 'C', product: 'php:php', name: 'PHP', priority: 'P1' },
    { cve: 'D', product: null, name: 'PHP-FPM', priority: 'P2' },
  ];
  const out = list.split(rows);
  assert.deepEqual(out.shown.map((r) => r.cve), ['B', 'D']);
  assert.deepEqual(out.hidden.map((r) => r.cve), ['A', 'C']);
  assert.equal(out.attackedHidden, 1);
  // an empty list hides nothing and changes no row
  const bare = createNotMine({ storage: fakeStorage() });
  const all = bare.split(rows);
  assert.equal(all.shown.length, 4);
  assert.equal(all.hidden.length, 0);
  assert.equal(all.attackedHidden, 0);
  assert.equal(bare.split(null).shown.length, 0);
});

test('the storage holds the list and reads it back', () => {
  const storage = fakeStorage();
  const list = createNotMine({ storage });
  list.add(PHP);
  list.add(DRUPAL);
  assert.equal(storage.map.get(NOT_MINE_KEY), JSON.stringify([PHP, DRUPAL]));
  const again = createNotMine({ storage });
  assert.deepEqual(again.read(), [PHP, DRUPAL]);
  // the old key of another feature is no list of products
  const foreign = fakeStorage({ ['cpv-' + NOT_MINE_KEY.slice('cveque-'.length)]: '{"a":1}' });
  assert.deepEqual(createNotMine({ storage: foreign }).read(), []);
});

test('broken or foreign storage is an empty list, never an error', () => {
  const broken = fakeStorage({ [NOT_MINE_KEY]: 'not json at all' });
  assert.deepEqual(readList(broken), []);
  assert.deepEqual(createNotMine({ storage: broken }).read(), []);
  const notArray = fakeStorage({ [NOT_MINE_KEY]: '{"product":"php:php"}' });
  assert.deepEqual(readList(notArray), []);
  const shapes = fakeStorage({
    [NOT_MINE_KEY]: JSON.stringify([null, 3, 'php', { product: 7, name: 9 }, { product: 'php:php' }, PHP]),
  });
  // the foreign shapes go away, the entries that hold stay
  assert.deepEqual(readList(shapes), [{ product: 'php:php', name: '' }, PHP]);
  // a storage that throws is no error either
  const throwing = {
    getItem() {
      throw new Error('private mode');
    },
    setItem() {
      throw new Error('private mode');
    },
    removeItem() {
      throw new Error('private mode');
    },
  };
  assert.deepEqual(readList(throwing), []);
  assert.equal(cleanEntry({ product: '  ', name: '  ' }), null);
  assert.equal(cleanEntry('php'), null);
});

test('the limit: at most 200 entries and names cut at 100 characters', () => {
  const storage = fakeStorage();
  const list = createNotMine({ storage });
  for (let i = 0; i < MAX_ENTRIES + 20; i++) list.add({ product: 'p:' + i, name: 'P' + i });
  assert.equal(list.read().length, MAX_ENTRIES);
  // the newest stay, the oldest go
  assert.equal(list.read()[0].product, 'p:20');
  assert.equal(list.read()[MAX_ENTRIES - 1].product, 'p:' + (MAX_ENTRIES + 19));
  const long = createNotMine({ storage: fakeStorage() });
  long.add({ product: 'x:x', name: 'n'.repeat(MAX_NAME + 40) });
  assert.equal(long.read()[0].name.length, MAX_NAME);
  // and the written list holds the same limits
  const out = fakeStorage();
  writeList(out, long.read());
  assert.deepEqual(readList(out), long.read());
});

test('add keeps one entry per product and remove takes it off', () => {
  const list = createNotMine({ storage: fakeStorage(), idsOf });
  assert.equal(list.add({ product: 'f5:nginx', name: 'nginx' }), true);
  // the same product by another id of its entity is no second entry
  assert.equal(list.add({ product: 'f5:nginx_open_source', name: 'nginx' }), false);
  assert.equal(list.read().length, 1);
  assert.equal(list.add(PHP), true);
  assert.equal(list.read().length, 2);
  // the name alone is the same product when one side has no id
  assert.equal(list.add({ product: null, name: 'nginx' }), false);
  assert.equal(list.add({ product: null, name: 'PHP' }), false);
  assert.equal(list.read().length, 2);
  assert.equal(list.remove({ product: 'f5:nginx', name: 'nginx' }), true);
  assert.equal(list.read().length, 1);
  // the other id of the entity is the same entry, gone with it
  assert.equal(list.remove({ product: 'f5:nginx_open_source', name: 'nginx' }), false);
  // takeOff is the same rule from the drawing side
  assert.equal(list.takeOff({ product: 'php:php', name: 'PHP' }), true);
  assert.equal(list.read().length, 0);
  // an entry without a product and a name is no entry at all
  assert.equal(list.add({ product: null, name: '' }), false);
});

test('clear takes the whole list off', () => {
  const list = createNotMine({ storage: fakeStorage() });
  list.add(PHP);
  list.add(DRUPAL);
  assert.equal(list.clear(), true);
  assert.deepEqual(list.read(), []);
  assert.equal(list.clear(), false);
});

test('the storage event of another tab reads the list again', () => {
  const storage = fakeStorage();
  const listeners = [];
  const win = {
    addEventListener: (type, fn) => {
      if (type === 'storage') listeners.push(fn);
    },
  };
  const seen = [];
  const list = createNotMine({ storage, onChange: (entries) => seen.push(entries), win });
  assert.equal(listeners.length, 1);
  // another tab writes the list and tells the window
  writeList(storage, [DRUPAL]);
  listeners[0]({ key: NOT_MINE_KEY });
  assert.deepEqual(list.read(), [DRUPAL]);
  assert.equal(seen.length, 1);
  // a key of another feature is none of its business
  listeners[0]({ key: 'cveque-environment' });
  assert.equal(seen.length, 1);
  // and a clear of the whole storage is
  writeList(storage, []);
  listeners[0]({ key: null });
  assert.deepEqual(list.read(), []);
  assert.equal(seen.length, 2);
});

test('onChange is told after every change', () => {
  const seen = [];
  const list = createNotMine({ storage: fakeStorage(), onChange: (entries) => seen.push(entries.length) });
  list.add(PHP);
  list.add(DRUPAL);
  list.remove(PHP);
  assert.deepEqual(seen, [1, 2, 1]);
});

test('rowBelongs is pure and reads nothing but what it is given', () => {
  assert.equal(rowBelongs(PHP, { product: 'php:php' }, null), true);
  assert.equal(rowBelongs({ product: null, name: 'PHP' }, { product: 'php:php', name: 'php' }, null), true);
  assert.equal(rowBelongs(null, PHP, null), false);
  assert.equal(rowBelongs(PHP, null, null), false);
});

test('the button text and the line text', () => {
  assert.equal(hideText('PHP'), "I don't have PHP");
  assert.equal(hideText('Drupal Core'), "I don't have Drupal Core");
  assert.equal(hideText('Zyxel Multiple Firewalls'), "I don't have this");
  assert.equal(hideText(''), "I don't have this");
  assert.equal(hideText(null), "I don't have this");
  assert.equal(lineText([], { hidden: 0, attacked: 0 }, false), '');
  // the whole form counts the CVEs of the rows it stands at
  assert.equal(lineText([PHP], { hidden: 1, attacked: 1 }, false), '1 CVE hidden: PHP. It is attacked.');
  assert.equal(lineText([PHP], { hidden: 1, attacked: 0 }, false), '1 CVE hidden: PHP.');
  assert.equal(lineText([PHP, DRUPAL], { hidden: 3, attacked: 2 }, false), '3 CVEs hidden: PHP, Drupal Core. 2 of them attacked.');
  assert.equal(lineText([PHP, DRUPAL], { hidden: 3, attacked: 0 }, false), '3 CVEs hidden: PHP, Drupal Core.');
  // the short form names none of them
  assert.equal(lineText([PHP, DRUPAL], { hidden: 3, attacked: 2 }, true), '3 CVEs hidden. 2 of them attacked.');
  assert.equal(lineText([PHP], { hidden: 3, attacked: 1 }, true), '3 CVEs hidden. It is attacked.');
  // more than three names, and the thousands of a big count
  const many = [
    { product: 'a', name: 'A' },
    { product: 'b', name: 'B' },
    { product: 'c', name: 'C' },
    { product: 'd', name: 'D' },
    { product: 'e', name: 'E' },
    { product: 'f', name: 'F' },
    { product: 'g', name: 'G' },
  ];
  assert.equal(lineText(many, { hidden: 1234, attacked: 0 }, false), '1,234 CVEs hidden: A, B, C and 4 more.');
  // none of their CVEs is in this list
  assert.equal(lineText([PHP], { hidden: 0, attacked: 0 }, false), 'Hidden: PHP. None of its CVEs is in this list.');
  assert.equal(lineText([PHP, DRUPAL], { hidden: 0, attacked: 0 }, false), 'Hidden: PHP, Drupal Core. None of their CVEs is in this list.');
  assert.equal(lineText([PHP, DRUPAL], { hidden: 0, attacked: 0 }, true), 'Hidden: PHP, Drupal Core.');
  assert.equal(lineText(many, { hidden: 0 }, true), 'Hidden: A, B, C and 4 more.');
});
