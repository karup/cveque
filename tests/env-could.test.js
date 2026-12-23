// "Could be yours": which CVEs of the world stand with a system whose product
// nobody has named (site/env-page/could.js).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { awaited, couldBeYours, productsOf } from '../site/env-page/could.js';
import { couldLine, whichHeadline, effectTail } from '../site/env-page/sentences.js';

const row = (cve, kind, priority = 'P1', product = null, name = 'A product') => ({ cve, kind, priority, product, name });
const world = {
  first: [
    row('CVE-1', 'edge', 'P1+', 'acme:wall', 'Acme Wall'),
    row('CVE-2', 'database', 'P1+', 'acme:db', 'Acme DB'),
    row('CVE-3', 'edge', 'P1', 'acme:gate', 'Acme Gate'),
    row('CVE-4', 'edge', 'P1', 'acme:wall', 'Acme Wall'),
    row('CVE-5', null, 'P1'),
    row('CVE-6', 'edge', 'P1', null, 'No id'),
  ],
};
const state = (systems, info) => ({
  environment: { places: { firewall: ['edge'], vpn: ['edge'], database: ['database'] } },
  drawing: { systems },
  systemInfo: new Map(Object.entries(info)),
});
const sys = (id, kind) => ({ id, kind, name: kind });

test('a system without a product keeps the CVEs of its kind, in the order of the world', () => {
  const st = state([sys('i', 'internet'), sys('a', 'firewall')], { a: { state: 'no_product' } });
  const could = couldBeYours(st, world);
  assert.deepEqual(could.bySystem.get('a').map((r) => r.cve), ['CVE-1', 'CVE-3', 'CVE-4', 'CVE-6']);
  assert.equal(could.attacked, 1);
});

test('two boxes of one kind do not count a CVE twice', () => {
  const st = state([sys('a', 'firewall'), sys('b', 'vpn'), sys('c', 'database')], {
    a: { state: 'no_product' },
    b: { state: 'no_product' },
    c: { state: 'no_product' },
  });
  const could = couldBeYours(st, world);
  assert.equal(could.bySystem.size, 3);
  assert.deepEqual(could.rows.map((r) => r.cve), ['CVE-1', 'CVE-2', 'CVE-3', 'CVE-4', 'CVE-6']);
});

test('a named product, a kind without a place and missing data give nothing', () => {
  const systems = [sys('a', 'firewall'), sys('b', 'vault')];
  const info = { a: { state: 'ok' }, b: { state: 'no_product' } };
  assert.equal(couldBeYours(state(systems, info), world).rows.length, 0);
  assert.deepEqual(awaited(state(systems, info)), []);
  assert.equal(couldBeYours(state(systems, { a: { state: 'no_product' } }), null).rows.length, 0);
  assert.equal(couldBeYours(null, null).rows.length, 0);
  // an older set of files has no places: nothing is claimed
  assert.equal(couldBeYours({ ...state(systems, { a: { state: 'no_product' } }), environment: {} }, world).rows.length, 0);
});

test('the products to choose from come once, the most urgent first, only with an id', () => {
  const choices = productsOf(world.first.filter((r) => r.kind === 'edge'));
  assert.deepEqual(choices.map((c) => [c.id, c.count]), [['acme:wall', 2], ['acme:gate', 1]]);
});

test('the words ask which are yours and never claim one', () => {
  assert.equal(whichHeadline(283), 'Which of these 283 CVEs are yours?');
  assert.equal(whichHeadline(1), 'Is this 1 CVE yours?');
  assert.equal(couldLine(0, 0, true), '');
  assert.match(couldLine(5, 1, true), /^1 is attacked now\. /);
  assert.match(couldLine(5, 0, false), /^ 5 more could be yours/);
  assert.equal(effectTail('SaaS added', [], { nothingYet: true }), ' SaaS added.');
});
