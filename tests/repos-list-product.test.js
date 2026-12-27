// The product lines of "Your list": the pure words and rules of the repo row
// and the headline of a repo that is a product, tested without a browser and
// without a network. The data comes from withProducts, the priorities of the
// waiting CVEs from the answer of the lookup, and the tag example from
// tagExampleOf; nothing here invents a rule of its own.
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  productRowText,
  handOf,
  urgentHand,
  handParts,
  handSentence,
  waitingText,
  moreText,
  productExportLines,
  withProducts,
} from '../site/repos/product.js';
import {
  isKnown,
  productAnswered,
  packagesLine,
  repoModel,
  summaryLine,
  headlineRepo,
  orderEntries,
  isClean,
  fixedLine,
  repoExportCells,
} from '../site/repos/results.js';

// The product of the tests, in the shape of the environment data.
const PRODUCTS = [{ id: 'php', name: 'PHP', role: 'runtime', cpe: ['php:php'], repos: ['php/php-src'], repo_tags: ['php-'] }];
const REPO = { key: 'php/php-src', owner: 'php', name: 'php-src', ref: null, status: 'ok', findings: [] };

// ---------------------------------------------------------------------------
// productRowText: every state of the row
// ---------------------------------------------------------------------------

test('productRowText says a failed lookup, and never a calm word', () => {
  assert.equal(
    productRowText({ id: 'php', name: 'PHP', version: null, failed: true }, REPO, 'php-1.2.3'),
    'PHP itself could not be checked.'
  );
  // the ref and the maybe list say nothing when the lookup failed
  assert.equal(
    productRowText(
      { id: 'php', name: 'PHP', version: '8.1.10', failed: true, maybe: ['CVE-2024-1'] },
      { ...REPO, ref: 'php-8.1.10' },
      'php-1.2.3'
    ),
    'PHP itself could not be checked.'
  );
});

test('productRowText names the version, and the CVEs that still need a check', () => {
  assert.equal(
    productRowText({ id: 'php', name: 'PHP', version: '8.1.10', maybe: [] }, REPO, 'php-1.2.3'),
    'PHP itself, version 8.1.10.'
  );
  // a version can still leave CVEs to check by hand
  assert.equal(
    productRowText({ id: 'php', name: 'PHP', version: '8.1.10', maybe: ['a', 'b', 'c', 'd', 'e'] }, REPO, 'php-1.2.3'),
    'PHP itself, version 8.1.10. 5 CVEs need a check by hand.'
  );
  assert.equal(
    productRowText({ id: 'php', name: 'PHP', version: '8.1.10', maybe: ['a'] }, REPO, 'php-1.2.3'),
    'PHP itself, version 8.1.10. 1 CVE needs a check by hand.'
  );
  // no maybe list at all: the plain version line
  assert.equal(
    productRowText({ id: 'php', name: 'PHP', version: '8.1.10' }, REPO, 'php-1.2.3'),
    'PHP itself, version 8.1.10.'
  );
});

test('productRowText counts the CVEs that depend on the version and asks for a tag', () => {
  const maybe = Array.from({ length: 34 }, (_, i) => 'CVE-2024-' + i);
  assert.equal(
    productRowText({ id: 'php', name: 'PHP', version: null, maybe }, REPO, 'php-1.2.3'),
    'PHP itself: 34 CVEs depend on the version. Give a tag, like php/php-src@php-1.2.3.'
  );
  assert.equal(
    productRowText({ id: 'php', name: 'PHP', version: null, maybe: ['CVE-2024-1'] }, REPO, 'php-1.2.3'),
    'PHP itself: 1 CVE depends on the version. Give a tag, like php/php-src@php-1.2.3.'
  );
  // nothing waits: the words of the environment page's product line, with the
  // tag as a full repo line
  assert.equal(
    productRowText({ id: 'php', name: 'PHP', version: null, maybe: [] }, REPO, 'php-1.2.3'),
    'PHP itself. Which of its CVEs apply depends on the version: give a tag, like php/php-src@php-1.2.3.'
  );
  assert.equal(
    productRowText({ id: 'php', name: 'PHP', version: null }, REPO, 'php-1.2.3'),
    'PHP itself. Which of its CVEs apply depends on the version: give a tag, like php/php-src@php-1.2.3.'
  );
});

test('productRowText tells a ref that names no version from no ref at all', () => {
  const maybe = ['a', 'b', 'c'];
  assert.equal(
    productRowText({ id: 'php', name: 'PHP', version: null, maybe }, { ...REPO, ref: 'main' }, 'php-1.2.3'),
    'PHP itself, but "main" names no version. 3 CVEs depend on the version. Give a release tag, like php/php-src@php-1.2.3.'
  );
  assert.equal(
    productRowText({ id: 'php', name: 'PHP', version: null, maybe: [] }, { ...REPO, ref: 'main' }, 'php-1.2.3'),
    'PHP itself, but "main" names no version. Give a release tag, like php/php-src@php-1.2.3.'
  );
  // the tag example is the one of the data, as tagExampleOf gives it
  assert.equal(
    productRowText({ id: 'php', name: 'PHP', version: null, maybe: ['a'] }, REPO, 'php-9.9.9'),
    'PHP itself: 1 CVE depends on the version. Give a tag, like php/php-src@php-9.9.9.'
  );
});

// ---------------------------------------------------------------------------
// handOf: the waiting CVEs with the priorities of the lookup
// ---------------------------------------------------------------------------

const RESULTS = [
  { cve: 'CVE-2024-0001', priority: 'P1+', epss: { score: 0.9 } },
  { cve: 'CVE-2024-0002', priority: 'P1', epss: { score: 0.5 } },
  { cve: 'CVE-2024-0003', priority: 'P2', epss: { score: 0.1 } },
  { cve: 'CVE-2024-0004', priority: 'Unscored', epss: null },
];

test('handOf carries the priority and the EPSS of the lookup answer', () => {
  const product = { id: 'php', name: 'PHP', version: null, maybe: ['CVE-2024-0001', 'CVE-2024-0002', 'CVE-2024-0003', 'CVE-2024-0004', 'CVE-2024-9999'] };
  assert.deepEqual(handOf(product, RESULTS), [
    { cve: 'CVE-2024-0001', priority: 'P1+', epss: 0.9 },
    { cve: 'CVE-2024-0002', priority: 'P1', epss: 0.5 },
    { cve: 'CVE-2024-0003', priority: 'P2', epss: 0.1 },
    { cve: 'CVE-2024-0004', priority: 'Unscored', epss: null },
    // the answer does not rate it: null for both, never a guess
    { cve: 'CVE-2024-9999', priority: null, epss: null },
  ]);
  // a failed product and odd input give none
  assert.deepEqual(handOf({ failed: true, maybe: ['CVE-2024-0001'] }, RESULTS), []);
  assert.deepEqual(handOf(null, RESULTS), []);
  assert.deepEqual(handOf({ maybe: 'no' }, RESULTS), []);
  assert.deepEqual(handOf({ maybe: ['CVE-2024-0001'] }, null), [
    { cve: 'CVE-2024-0001', priority: null, epss: null },
  ]);
});

// ---------------------------------------------------------------------------
// urgentHand: the order of the buttons and the counts
// ---------------------------------------------------------------------------

test('urgentHand puts the P1+ first, then the P1 by EPSS from the high to the low', () => {
  const hand = [
    { cve: 'CVE-A', priority: 'P1', epss: 0.2 },
    { cve: 'CVE-B', priority: 'P1+', epss: 0.3 },
    { cve: 'CVE-C', priority: 'P1', epss: 0.8 },
    { cve: 'CVE-D', priority: 'P2', epss: 0.99 },
    { cve: 'CVE-E', priority: 'P1', epss: null },
    { cve: 'CVE-F', priority: 'P1+', epss: 0.1 },
    { cve: 'CVE-G', priority: null, epss: 0.5 },
  ];
  const out = urgentHand(hand, 5);
  assert.deepEqual(
    out.shown.map((x) => x.cve),
    ['CVE-B', 'CVE-F', 'CVE-C', 'CVE-A', 'CVE-E']
  );
  // P2, P4 and the unrated never stand as buttons
  assert.equal(out.more, 0);
  assert.equal(out.attacked, 2);
});

test('urgentHand holds at most max buttons and counts the rest', () => {
  const hand = Array.from({ length: 17 }, (_, i) => ({
    cve: 'CVE-' + String(i).padStart(2, '0'),
    priority: i < 3 ? 'P1+' : 'P1',
    epss: (17 - i) / 100,
  }));
  const out = urgentHand(hand, 5);
  assert.equal(out.shown.length, 5);
  assert.equal(out.more, 12);
  assert.equal(out.attacked, 3);
  // the default is 5, and the order is P1+ first, then EPSS
  const def = urgentHand(hand);
  assert.deepEqual(def.shown.map((x) => x.cve), ['CVE-00', 'CVE-01', 'CVE-02', 'CVE-03', 'CVE-04']);
  // odd input
  assert.deepEqual(urgentHand(null), { shown: [], more: 0, attacked: 0 });
  assert.deepEqual(urgentHand([]), { shown: [], more: 0, attacked: 0 });
});

// ---------------------------------------------------------------------------
// the words of the headline and of the subline
// ---------------------------------------------------------------------------

test('handSentence and handParts are the headline of the attacked ones that wait', () => {
  assert.equal(handSentence('php', 'php-src', 5), '5 attacked CVEs may hit php/php-src: check by hand.');
  assert.equal(handSentence('php', 'php-src', 1), '1 attacked CVE may hit php/php-src: check by hand.');
  // the parts of the two tones join to the whole sentence
  assert.equal(handParts('nginx', 'nginx', 3).join(''), handSentence('nginx', 'nginx', 3));
  assert.deepEqual(handParts('php', 'php-src', 3), ['3 attacked CVEs may hit ', 'php/php-src', ': check by hand.']);
});

test('waitingText and moreText count in words', () => {
  assert.equal(waitingText(34), '34 CVEs to check by hand.');
  assert.equal(waitingText(1), '1 CVE to check by hand.');
  assert.equal(moreText(12), 'and 12 more urgent ones');
  assert.equal(moreText(1), 'and 1 more urgent one');
});

// ---------------------------------------------------------------------------
// productExportLines: the line of the text export
// ---------------------------------------------------------------------------

test('productExportLines carries one line per product that waits or failed', () => {
  const products = [
    ...PRODUCTS,
    { id: 'openssl', name: 'OpenSSL', cpe: ['openssl:openssl'], repos: ['openssl/openssl'], repo_tags: ['openssl-'] },
  ];
  const check = {
    repos: [
      { key: 'php/php-src', owner: 'php', name: 'php-src', ref: null, product: { id: 'php', name: 'PHP', version: null, maybe: ['a', 'b'] } },
      { key: 'openssl/openssl', owner: 'openssl', name: 'openssl', ref: 'openssl-3.0.0', product: { id: 'openssl', name: 'OpenSSL', version: '3.0.0', maybe: [] } },
      { key: 'j/juice', owner: 'j', name: 'juice', ref: null, product: undefined },
      { key: 'x/x', owner: 'x', name: 'x', ref: null, product: { id: 'php', name: 'PHP', version: null, failed: true } },
    ],
  };
  assert.deepEqual(productExportLines(check, products), [
    'PHP itself: 2 CVEs depend on the version. Give a tag, like php/php-src@php-1.2.3.',
    'PHP itself could not be checked.',
  ]);
  // no check, no repos, odd input: no lines and no throw
  assert.deepEqual(productExportLines(null, products), []);
  assert.deepEqual(productExportLines({ repos: 'no' }, null), []);
});

// ---------------------------------------------------------------------------
// the whole path: withProducts, then the words and the buttons of the row
// ---------------------------------------------------------------------------

test('withProducts into handOf and urgentHand gives the row of the no-tag repo', () => {
  const answer = {
    systems: [
      {
        ref: 'php/php-src',
        unknown_products: [],
        affected: [{ cve: 'CVE-2007-3205', fixed_in: null }],
        maybe: [{ cve: 'CVE-2024-0001' }, { cve: 'CVE-2024-0002' }, { cve: 'CVE-2024-0003' }],
      },
    ],
    results: RESULTS,
  };
  const enriched = withProducts({ repos: [REPO] }, PRODUCTS, answer);
  const product = enriched.repos[0].product;
  assert.equal(product.version, null);
  assert.equal(product.sure.length, 1);
  assert.equal(product.maybe.length, 3);
  const out = urgentHand(handOf(product, answer.results), 5);
  assert.deepEqual(out.shown.map((x) => x.cve), ['CVE-2024-0001', 'CVE-2024-0002']);
  assert.equal(out.attacked, 1);
  assert.equal(
    productRowText(product, enriched.repos[0], 'php-1.2.3'),
    'PHP itself: 3 CVEs depend on the version. Give a tag, like php/php-src@php-1.2.3.'
  );
});

test('a failed lookup keeps the answer of the repos and says so in the row', () => {
  const failed = withProducts({ repos: [REPO] }, PRODUCTS, null);
  const product = failed.repos[0].product;
  assert.equal(product.failed, true);
  assert.equal(failed.repos[0].status, 'ok'); // the answer of the repos stands
  assert.deepEqual(handOf(product, null), []);
  assert.equal(productRowText(product, failed.repos[0], 'php-1.2.3'), 'PHP itself could not be checked.');
});

// ---------------------------------------------------------------------------
// the review of 2026-12-27: the six findings of task 104
// ---------------------------------------------------------------------------

test('a repo whose product the data answered for is known, whatever its packages did', () => {
  // the one rule of "known": read, or our own data answered for its product
  assert.equal(isKnown({ status: 'ok' }), true);
  assert.equal(isKnown({ status: 'no-packages' }), false);
  assert.equal(isKnown({ status: 'failed' }), false);
  assert.equal(isKnown({ status: 'no-packages', product: { id: 'php', name: 'PHP', version: null, maybe: [] } }), true);
  assert.equal(isKnown({ status: 'failed', product: { id: 'php', name: 'PHP', version: '8.1.10', sure: [], maybe: [] } }), true);
  // a lookup that failed answers nothing: the repo is not known by its product
  assert.equal(isKnown({ status: 'failed', product: { id: 'php', name: 'PHP', version: null, failed: true } }), false);
  assert.equal(productAnswered({ product: { id: 'php', failed: true } }), false);
  assert.equal(productAnswered(null), false);
});

test('the model reads the one rule of known: counts, first line, order, summary and headline', () => {
  const repo = {
    key: 'php/php-src',
    owner: 'php',
    name: 'php-src',
    ref: 'php-8.1.10',
    status: 'failed', // the packages were not read: the row stays known anyway
    findings: [],
    product: {
      id: 'php',
      name: 'PHP',
      version: '8.1.10',
      sure: [{ cve: 'CVE-2024-4577', fixed: '8.1.29' }],
      maybe: [],
      update: { version: '8.2.37', later_than: false, repairs: 62, of: 63, maybe: 0, own: 1, own_urgent: 0 },
    },
  };
  const model = repoModel({ repos: [repo], advisories: new Map() }, [{ cve: 'CVE-2024-4577', priority: 'P1+' }]);
  const entry = model.entries[0];
  assert.equal(entry.known, true);
  assert.equal(entry.checked, false); // the packages themselves were not read
  assert.equal(entry.counts['P1+'], 1);
  // the update the library names, never the highest fixed version of the CVEs
  assert.equal(entry.first.lead, 'First: update php-src itself to 8.2.37.');
  assert.equal(entry.first.rest, ' Repairs 62 of 63. It has 1 known CVE of its own.');
  const without = { ...repo, product: { ...repo.product, update: undefined } };
  const line = repoModel({ repos: [without], advisories: new Map() }, []).entries[0].first;
  assert.equal(line.lead, undefined);
  // without a tag nobody can say that a newer release exists
  const untagged = { ...repo, ref: null, product: { ...repo.product, version: null, update: undefined } };
  assert.equal(repoModel({ repos: [untagged], advisories: new Map() }, []).entries[0].first, null);
  // finding 1: what happened to the packages is one quiet line
  assert.deepEqual(entry.quiet, ['Its packages were not checked: GitHub did not answer.']);
  // finding 1: it counts as checked and stands in the order and the headline
  assert.match(summaryLine(model.entries, 1, 1, 0), /^1 repo: 1 checked, 0 not/);
  assert.equal(headlineRepo(model.entries).name, 'php-src');
  assert.equal(orderEntries(model.entries)[0].key, 'php/php-src');
});

test('the packages of a known row stand as one quiet line, in the words of the review', () => {
  assert.equal(packagesLine({ status: 'no-packages' }), 'Its packages: no package list found.');
  assert.equal(packagesLine({ status: 'failed' }), 'Its packages were not checked: GitHub did not answer.');
  assert.equal(packagesLine({ status: 'limit' }), 'Its packages were not checked: GitHub allows 60 questions an hour.');
  assert.equal(packagesLine({ status: 'not-found' }), 'Its packages were not checked: GitHub does not show this repo: it is private or the name is wrong.');
});

test('the words "nothing could be checked" never stand on a row with a product', () => {
  const base = { key: 'p/p', owner: 'p', name: 'p', ref: 'php-8.1.10', status: 'ok', findings: [] };
  // a product that waits for a check by hand: no calm first line at all
  const waiting = repoModel(
    { repos: [{ ...base, product: { id: 'php', name: 'PHP', version: '8.1.10', sure: [], maybe: ['CVE-2024-1'] } }], advisories: new Map() },
    []
  );
  assert.equal(waiting.entries[0].first, null);
  // the same shape without a product keeps the calm sentence of today
  const plain = repoModel(
    { repos: [{ ...base, notes: ['a note'] }], advisories: new Map() },
    []
  );
  assert.equal(plain.entries[0].first.plain, 'No CVE found in what could be checked.');
});

test('the tick never stands on a product without a version', () => {
  const entry = {
    repo: { status: 'ok', noVersion: 0, product: { id: 'php', name: 'PHP', version: null } },
    counts: { total: 0 },
    without: [],
    notes: [],
  };
  assert.equal(isClean(entry), false);
  entry.repo.product.version = '8.1.10';
  assert.equal(isClean(entry), true);
});

test('the subline clause names the attacked ones among the waiters, and nothing when there is none', () => {
  assert.equal(waitingText(34), '34 CVEs to check by hand.');
  assert.equal(waitingText(34, 3), '34 CVEs to check by hand, 3 of them attacked.');
  assert.equal(waitingText(1), '1 CVE to check by hand.');
  assert.equal(waitingText(1, 1), '1 CVE to check by hand, 1 of them attacked.');
});

test('an own row with a fixed version stands the way a package row stands', () => {
  const byKey = new Map([['php/php-src', { key: 'php/php-src', owner: 'php', name: 'php-src' }]]);
  assert.equal(fixedLine({ own: true, fixed: '8.1.29', repos: ['php/php-src'] }, byKey), 'Fixed in 8.1.29, in php-src');
  // where the answer names none, the advice of the project itself stays
  assert.equal(fixedLine({ own: true, fixed: null, repos: ['php/php-src'] }, byKey), 'Look for a newer release');
  // and the export cell carries the version the answer names
  const cells = repoExportCells([{ own: true, fixed: '8.1.29', repos: ['php/php-src'] }], byKey);
  assert.deepEqual(cells.fixed, ['8.1.29']);
});
