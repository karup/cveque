// The product a repo is: pure functions, tested without a browser and without
// a network. The data fields are the two optional ones of an entry of
// "products": "repos" (the GitHub repos that hold the product's own code) and
// "repo_tags" (what may stand before the version in its release tags).
import test from 'node:test';
import assert from 'node:assert/strict';
import { productOfRepo, versionOfTag, tagExample, productAsks, withProducts } from '../site/repos/product.js';

// The products of the tests, in the shape of the environment data.
const PRODUCTS = [
  { id: 'php', name: 'PHP', role: 'runtime', cpe: ['php:php'], repos: ['php/php-src'], repo_tags: ['php-'] },
  { id: 'openssl', name: 'OpenSSL', role: 'library', cpe: ['openssl:openssl'], repos: ['openssl/openssl'], repo_tags: ['openssl-', 'OpenSSL_'] },
  { id: 'nginx', name: 'nginx', role: 'webserver', cpe: ['f5:nginx'] }, // older data: no repos
  { id: 'nameless', name: 'Nameless', role: 'runtime', repos: ['nameless/repo'] }, // no cpe: nothing to ask
];

// ---------------------------------------------------------------------------
// productOfRepo
// ---------------------------------------------------------------------------

test('productOfRepo finds the product whose repos hold the repo, without case', () => {
  assert.equal(productOfRepo(PRODUCTS, 'php', 'php-src').id, 'php');
  // the case of the repo and of the data does not matter
  assert.equal(productOfRepo(PRODUCTS, 'PHP', 'PHP-SRC').id, 'php');
  assert.equal(productOfRepo([{ id: 'php', name: 'PHP', repos: ['PHP/Php-Src'] }], 'php', 'php-src').id, 'php');
  // the first product in the order of the data wins
  const twice = [
    { id: 'a', name: 'A', repos: ['x/y'] },
    { id: 'b', name: 'B', repos: ['x/y'] },
  ];
  assert.equal(productOfRepo(twice, 'x', 'y').id, 'a');
});

test('productOfRepo never matches by likeness: a fork is no product', () => {
  assert.equal(productOfRepo(PRODUCTS, 'me', 'php-src'), null);
  assert.equal(productOfRepo(PRODUCTS, 'php', 'src'), null);
  assert.equal(productOfRepo(PRODUCTS, 'phps', 'php-src'), null);
  assert.equal(productOfRepo(PRODUCTS, 'php', 'php-src2'), null);
  assert.equal(productOfRepo(PRODUCTS, 'x', 'y'), null);
});

test('productOfRepo gives null on older data and on odd input, and never throws', () => {
  // older data: the entry has no "repos"
  assert.equal(productOfRepo(PRODUCTS, 'nginx', 'nginx'), null);
  assert.equal(productOfRepo([{ id: 'old' }], 'php', 'php-src'), null);
  assert.equal(productOfRepo([{ id: 'x', repos: null }], 'php', 'php-src'), null);
  assert.equal(productOfRepo([{ id: 'x', repos: 'php/php-src' }], 'php', 'php-src'), null);
  // entries that are not text are left out
  assert.equal(productOfRepo([{ id: 'x', repos: [null, 5, 'php/php-src'] }], 'php', 'php-src').id, 'x');
  // no products at all, no owner or name
  assert.equal(productOfRepo(null, 'php', 'php-src'), null);
  assert.equal(productOfRepo(undefined, 'php', 'php-src'), null);
  assert.equal(productOfRepo(PRODUCTS, null, 'php-src'), null);
  assert.equal(productOfRepo(PRODUCTS, 'php', undefined), null);
});

// ---------------------------------------------------------------------------
// versionOfTag: the whole table of the task
// ---------------------------------------------------------------------------

test('versionOfTag reads the version a tag names, the whole table', () => {
  const table = [
    ['php-8.3.0', ['php-'], '8.3.0'],
    ['php-8.3.0RC1', ['php-'], null], // a pre-release is no version
    ['v1.31.2', ['v'], '1.31.2'],
    ['1.31.2', ['v'], '1.31.2'], // a tag that is only the version always counts
    ['OpenSSL_1_1_1k', ['openssl-', 'OpenSSL_'], '1.1.1k'],
    ['REL_15_3', ['REL_', 'REL'], '15.3'],
    ['REL9_6_24', ['REL_', 'REL'], '9.6.24'],
    ['REL_19_RC2', ['REL_', 'REL'], null],
    ['REL_19_STABLE', ['REL_', 'REL'], null],
    ['V_9_8_P1', ['V_'], '9.8p1'],
    ['release-4-13-7', ['release-'], '4.13.7'],
    ['7.1.2-38', [], '7.1.2-38'],
    ['2.4.7-p3', [], '2.4.7-p3'],
    ['rel/2.25.6', ['rel/', 'log4j-'], '2.25.6'],
    ['n8n@1.2.3', ['n8n@'], '1.2.3'],
    ['api/v1.57.0', ['v', 'docker-v'], null], // a tag of another part
    ['v3.16.0a3', ['v'], null],
    ['v7.4-rc7', ['v'], null],
    ['v3.6-dev2', ['v'], null],
    ['v15.0.0-canary.1', ['v'], null],
    ['v2', ['v'], null], // at least two numbers
    ['main', ['v'], null], // a branch
    ['0123456789abcdef0123456789abcdef01234567', ['v'], null], // a commit
    [null, ['v'], null],
    ['', ['v'], null],
  ];
  for (const [ref, starts, want] of table) {
    assert.equal(versionOfTag(ref, starts), want, JSON.stringify(ref) + ' with ' + JSON.stringify(starts));
  }
});

test('versionOfTag takes the longest start, compared without case', () => {
  // "OpenSSL_" is longer than "openssl-", but only "OpenSSL_" is the prefix
  assert.equal(versionOfTag('OpenSSL_1_1_1k', ['openssl-', 'OpenSSL_']), '1.1.1k');
  // the case of the start does not matter
  assert.equal(versionOfTag('PHP-8.3.0', ['php-']), '8.3.0');
  assert.equal(versionOfTag('php-8.3.0', ['PHP-']), '8.3.0');
  // of two starts that both fit, the longest wins: "REL_" leaves "15_3"
  assert.equal(versionOfTag('REL_15_3', ['REL', 'REL_']), '15.3');
  // no start fits: the whole ref is the rest, and it must be a version
  assert.equal(versionOfTag('1.31.2', ['v']), '1.31.2');
  assert.equal(versionOfTag('8.3.0', ['php-', 'v']), '8.3.0');
  // no starts at all, and odd starts
  assert.equal(versionOfTag('1.2.3', null), '1.2.3');
  assert.equal(versionOfTag('1.2.3', []), '1.2.3');
  assert.equal(versionOfTag('1.2.3', [null, 5, '']), '1.2.3');
  assert.equal(versionOfTag(null, ['v']), null);
  assert.equal(versionOfTag(5, ['v']), null);
});

test('versionOfTag keeps the letter and the p part in lower case and the p separator right', () => {
  // "_" between numbers becomes "."; "-" becomes "." only when the rest holds
  // no "." and no "_"
  assert.equal(versionOfTag('4-13-7', ['']), '4.13.7');
  assert.equal(versionOfTag('7.1.2-38', []), '7.1.2-38', 'the rest holds a "."');
  assert.equal(versionOfTag('9_8_P1', ['']), '9.8p1', 'the "_" before the p part is dropped');
  assert.equal(versionOfTag('2.4.7-p3', []), '2.4.7-p3', 'the "-" before the p part stays');
  assert.equal(versionOfTag('2.4.7.p3', []), '2.4.7.p3', 'the "." before the p part stays');
  assert.equal(versionOfTag('1.2.3K', []), '1.2.3k', 'the letter stays, in lower case');
  assert.equal(versionOfTag('1.2.3P2', []), '1.2.3p2');
  // a letter and a p part together
  assert.equal(versionOfTag('1.2.3aP2', []), '1.2.3ap2');
});

// ---------------------------------------------------------------------------
// tagExample
// ---------------------------------------------------------------------------

test('tagExample shows a tag of the first start, with 1_2_3 when it ends in _', () => {
  assert.equal(tagExample(['php-']), 'php-1.2.3');
  assert.equal(tagExample(['v']), 'v1.2.3');
  assert.equal(tagExample(['OpenSSL_', 'openssl-']), 'OpenSSL_1_2_3');
  assert.equal(tagExample(['REL_']), 'REL_1_2_3');
  assert.equal(tagExample(['n8n@']), 'n8n@1.2.3');
  // without starts: the version alone
  assert.equal(tagExample([]), '1.2.3');
  assert.equal(tagExample(null), '1.2.3');
  assert.equal(tagExample(undefined), '1.2.3');
  assert.equal(tagExample([null]), '1.2.3');
});

// ---------------------------------------------------------------------------
// productAsks
// ---------------------------------------------------------------------------

test('productAsks gives one lookup entry per repo that is a product, in order', () => {
  const repos = [
    { key: 'php/php-src@php-8.3.0', owner: 'php', name: 'php-src', ref: 'php-8.3.0' },
    { key: 'me/flask', owner: 'me', name: 'flask', ref: null }, // no product
    { key: 'openssl/openssl', owner: 'openssl', name: 'openssl', ref: 'OpenSSL_1_1_1k' },
    { key: 'nameless/repo', owner: 'nameless', name: 'repo', ref: 'v1.0' }, // no cpe: nothing to ask
  ];
  assert.deepEqual(productAsks(repos, PRODUCTS), [
    { ref: 'php/php-src@php-8.3.0', products: ['php:php'], version: '8.3.0' },
    { ref: 'openssl/openssl', products: ['openssl:openssl'], version: '1.1.1k' },
  ]);
});

test('productAsks takes the version from the tag and computes the key without one', () => {
  const repos = [
    { owner: 'php', name: 'php-src', ref: null },
    { owner: 'php', name: 'php-src', ref: 'main' }, // a branch names no version
  ];
  assert.deepEqual(productAsks(repos, PRODUCTS), [
    { ref: 'php/php-src', products: ['php:php'], version: null },
    { ref: 'php/php-src@main', products: ['php:php'], version: null },
  ]);
  // no repos at all, and odd products
  assert.deepEqual(productAsks(null, PRODUCTS), []);
  assert.deepEqual(productAsks([{ owner: 'php', name: 'php-src', ref: null }], null), []);
});

// ---------------------------------------------------------------------------
// withProducts
// ---------------------------------------------------------------------------

// One check of "Your list", the shape ask.js gives it.
function checkOf() {
  return {
    repos: [
      { key: 'php/php-src@php-8.3.0', owner: 'php', name: 'php-src', ref: 'php-8.3.0', status: 'ok', findings: [] },
      { key: 'me/flask', owner: 'me', name: 'flask', ref: null, status: 'ok', findings: [] },
    ],
    advisories: new Map(),
  };
}

test('withProducts carries the answer of the lookup on each product result', () => {
  const check = checkOf();
  const answer = {
    systems: [
      {
        ref: 'php/php-src@php-8.3.0',
        unknown_products: [],
        not_affected: 2,
        update: null,
        affected: [
          { cve: 'CVE-2024-0201', fixed_in: '8.3.1', repaired_by: { update: true, near: false } },
          { cve: 'CVE-2024-0202', fixed_in: null },
        ],
        maybe: [{ cve: 'CVE-2024-0204', why: 'platform' }],
      },
    ],
    results: [],
  };
  const out = withProducts(check, PRODUCTS, answer);
  // the copy: the check it got is never changed
  assert.equal(check.repos[0].product, undefined);
  assert.notEqual(out, check);
  assert.notEqual(out.repos, check.repos);
  assert.notEqual(out.repos[0], check.repos[0]);
  // the product result carries the product
  assert.deepEqual(out.repos[0].product, {
    id: 'php',
    name: 'PHP',
    version: '8.3.0',
    sure: [
      { cve: 'CVE-2024-0201', fixed: '8.3.1' },
      { cve: 'CVE-2024-0202', fixed: null },
    ],
    maybe: ['CVE-2024-0204'],
  });
  // the other fields stand, and the repo that is no product is left as it is
  assert.equal(out.repos[0].status, 'ok');
  assert.equal(out.advisories, check.advisories);
  assert.equal(out.repos[1], check.repos[1]);
  assert.equal(out.repos[1].product, undefined);
});

test('withProducts says a failed or refused answer, never an empty list that reads as clean', () => {
  const check = checkOf();
  // no answer at all: the lookup failed or was refused
  const none = withProducts(check, PRODUCTS, null);
  assert.deepEqual(none.repos[0].product, { id: 'php', name: 'PHP', version: '8.3.0', failed: true });
  assert.equal(none.repos[0].product.sure, undefined);
  assert.equal(none.repos[0].product.maybe, undefined);
  // an answer without the system of the repo: refused for it
  const missing = withProducts(check, PRODUCTS, { systems: [{ ref: 'other', affected: [], maybe: [] }] });
  assert.deepEqual(missing.repos[0].product, { id: 'php', name: 'PHP', version: '8.3.0', failed: true });
  // an answer whose products the data does not know says nothing: also failed
  const unknown = withProducts(check, PRODUCTS, {
    systems: [{ ref: 'php/php-src@php-8.3.0', unknown_products: ['php:php'], affected: [], maybe: [] }],
  });
  assert.deepEqual(unknown.repos[0].product, { id: 'php', name: 'PHP', version: '8.3.0', failed: true });
  // and a product the data gives no names for was never asked: also failed
  const nameless = withProducts(
    { repos: [{ key: 'nameless/repo', owner: 'nameless', name: 'repo', ref: 'v1.0' }] },
    PRODUCTS,
    null
  );
  assert.deepEqual(nameless.repos[0].product, { id: 'nameless', name: 'Nameless', version: null, failed: true });
});

test('withProducts on a check without products changes nothing', () => {
  const check = checkOf();
  const out = withProducts(check, [{ id: 'nginx', name: 'nginx', cpe: ['f5:nginx'] }], null);
  assert.equal(out.repos[0], check.repos[0]);
  assert.equal(out.repos[1], check.repos[1]);
  // odd input never throws
  assert.deepEqual(withProducts(null, PRODUCTS, null).repos, []);
  assert.deepEqual(withProducts({}, null, null).repos, []);
});