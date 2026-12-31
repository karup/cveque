// The worker core, called directly in node: every function of the fixed list
// over a small hand-made set, the loading rules (the first page, once at the
// first need, two calls one load, a failed load tries again, a new set loads
// every table again), and the guards. The messages over a fake worker are in
// tests/local-api.test.js; the real export against the recorded library
// answers is in tests/local-oracle-worker.test.js.

import test from 'node:test';
import assert from 'node:assert/strict';
import { createWorker, splitAnswer, FUNCTIONS } from '../site/local/worker.js';
import { LOAD_FAILED_LINE } from '../site/local/errors.js';
import { OFFLINE_LINE } from '../site/words.js';
import {
  buildScores,
  buildNames,
  buildWeakness,
  buildIndex,
  buildCvePart,
  memoryServer,
  sha256Hex,
  NO_EPSS,
  NO_PERCENTILE,
  NO_NAME,
} from './fixtures/local/bins.mjs';

const BASE = 'https://set.test/';

const NAMES = {
  scores: 'scores.0123456789abcdef.bin',
  namesBin: 'names.1111111111111111.bin',
  namesTxt: 'names.2222222222222222.txt',
  weakness: 'weakness.3333333333333333.bin',
  kev: 'kev.4444444444444444.json',
  products: 'products.5555555555555555.txt',
  environment: 'environment.6666666666666666.json',
  overviewWeek: 'overview-week.7777777777777777.json',
  cPart: 'c/000.8888888888888888.json',
};

const COUNTS = { cves: 5, epss: 4, kev: 1, products: 4, without_products: 102817 };

// Five CVEs: a KEV one, a plain one, a rejected one, a score-less one and an
// "awaiting analysis" one.
function scoreRows() {
  return [
    { year: 2024, number: 1, priority: 0, cvss10: 98, cvssVersion: 31, epss100000: 90000, percentile10000: 9900, flags: 1 },
    { year: 2024, number: 2, priority: 4, cvss10: 55, cvssVersion: 30, epss100000: 15000, percentile10000: 4000, flags: 0 },
    { year: 2024, number: 3, priority: 4, cvss10: 40, cvssVersion: 30, epss100000: 10000, percentile10000: 2000, flags: 64 },
    { year: 2024, number: 4, priority: 255, cvss10: 0, cvssVersion: 0, epss100000: NO_EPSS, percentile10000: NO_PERCENTILE, flags: 128 },
    { year: 2024, number: 5, priority: 1, cvss10: 65, cvssVersion: 31, epss100000: 25000, percentile10000: 6000, flags: 256 },
  ];
}

const ENVIRONMENT = {
  decision: { rows: [] },
  weakness_groups: [],
  entities: [{ id: 'e1', name: 'E1' }],
  products: [{ id: 'p1', name: 'P1', cpe: ['acme:widget'] }],
  parsers: [],
  layouts: null,
  does: null,
};

const OVERVIEW = {
  period: 'week',
  since: '2024-01-01',
  total: 5,
  unscored: 1,
  counts: { 'P1+': 1, P1: 1, P2: 0, P3: 0, P4: 2 },
  first_total: 5,
  first: [],
  dots: [],
};

const C_PART = [
  {
    cve: 'CVE-2024-0001',
    description: 'Acme widget remote code execution.',
    cvss: {
      score: 9.8,
      version: '3.1',
      severity: 'CRITICAL',
      vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      source: 'nvd@nist.gov',
    },
    reason: 'Listed in CISA KEV: attackers are known to use it',
    kev: {
      added: '2024-01-01',
      due: '2024-01-22',
      ransomware: true,
      name: 'Acme Widget RCE',
      vendor_project: 'acme',
      product: 'widget',
    },
    extra: {},
    records: {},
    published: '2024-01-02T00:00:00',
    vendor: 'acme',
    product: 'widget',
  },
  {
    cve: 'CVE-2024-0002',
    description: 'Acme gadget overflow.',
    cvss: {
      score: 5.5,
      version: '3.0',
      severity: 'MEDIUM',
      vector: 'CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N',
      source: 'nvd@nist.gov',
    },
    reason: 'CVSS 5.5 is below 6.0 and EPSS 15% is below 20%',
    kev: null,
    extra: {},
    records: {},
    published: '2024-01-03T00:00:00',
    vendor: 'acme',
    product: 'gadget',
  },
  {
    cve: 'CVE-2024-0004',
    description: 'Reserved.',
    cvss: null,
    reason: 'CVSS and EPSS score missing',
    kev: null,
    extra: {},
    records: {},
    published: null,
    vendor: null,
    product: null,
  },
];

// The rows of the one product of the set: a platform maybe, a range that is
// affected at 1.0, and the row of a rejected CVE that must be left out.
const WIDGET_ROWS = [
  { cve: 'CVE-2024-0001', version: '', version_update: '', start: '', start_incl: false, end: '', end_incl: false, platform: true },
  { cve: 'CVE-2024-0002', version: '', version_update: '', start: '1.0', start_incl: true, end: '2.0', end_incl: false, platform: false },
  { cve: 'CVE-2024-0003', version: '', version_update: '', start: '', start_incl: false, end: '', end_incl: false, platform: false },
];

function jsonBytes(value) {
  return new TextEncoder().encode(JSON.stringify(value));
}

async function bucketOf(productId) {
  const digest = await globalThis.crypto.subtle.digest('SHA-1', new TextEncoder().encode(productId));
  let hex = '';
  for (const byte of new Uint8Array(digest)) hex += byte.toString(16).padStart(2, '0');
  return hex.slice(0, 2);
}

/**
 * The hand-made set: every file the worker may need, named like the real set
 * (a hash in the name), with the sizes and checksums index.json checks.
 */
async function makeSet(overrides = {}) {
  const bucket = await bucketOf('acme:widget');
  const data = {
    [NAMES.scores]: buildScores(overrides.scoreRows || scoreRows()),
    [NAMES.namesBin]: buildNames([0, 1, 0, NO_NAME, NO_NAME]),
    [NAMES.namesTxt]: new TextEncoder().encode('acme\twidget\n\tgadget\n'),
    [NAMES.weakness]: buildWeakness([89, 0, 0, 0, 0]),
    [NAMES.kev]: jsonBytes({
      'CVE-2024-0001': { added: '2024-01-01', due: '2024-01-22', ransomware: true, name: 'Acme Widget RCE' },
    }),
    [NAMES.products]: new TextEncoder().encode('aa:one\t1\naa:two\t1\nacme:widget\t2\nother:thing\t0\n'),
    [NAMES.environment]: jsonBytes(ENVIRONMENT),
    [NAMES.overviewWeek]: jsonBytes(OVERVIEW),
    [NAMES.cPart]: buildCvePart(C_PART),
    ['p/' + bucket + '.9999999999999999.json']: jsonBytes({ 'acme:widget': WIDGET_ROWS }),
  };
  const indexFiles = {};
  for (const [name, bytes] of Object.entries(data)) {
    indexFiles[name] = { bytes: bytes.length, sha256: await sha256Hex(bytes) };
  }
  const files = new Map();
  files.set(
    'index.json',
    buildIndex(indexFiles, { counts: COUNTS, ...(overrides.indexExtra || {}) })
  );
  for (const [name, bytes] of Object.entries(data)) files.set(name, bytes);
  const server = memoryServer(files);
  return { server, bucket, indexFiles };
}

function workerOn(server, extra = {}) {
  return createWorker({ fetch: server.fetch, baseUrl: BASE, ...extra });
}

function isWorkerError(status, code) {
  return (err) => err.name === 'WorkerError' && err.status === status && err.code === code;
}

test('the fixed list holds the eight functions and no getSources', () => {
  assert.deepEqual([...FUNCTIONS], [
    'getHealth',
    'getMeta',
    'getEnvironment',
    'getOverview',
    'getProducts',
    'lookup',
    'score',
    'getDetail',
  ]);
});

test('an unknown function name is refused', async () => {
  const { server } = await makeSet();
  const worker = workerOn(server);
  await assert.rejects(worker.dispatch('getSources', []), isWorkerError(422, 'validation'));
});

test('getHealth answers from the index alone', async () => {
  const { server } = await makeSet();
  const worker = workerOn(server);
  assert.deepEqual(await worker.dispatch('getHealth', []), { status: 'ok', refreshing: false });
  assert.deepEqual(await worker.dispatch('getHealth', []), { status: 'ok', refreshing: false });
  // the index loaded once and stayed
  assert.equal(server.seen.filter((r) => r.url.endsWith('index.json')).length, 1);
});

test('no server and no files: getHealth throws the one sentence of a failed load', async () => {
  const empty = memoryServer(new Map());
  await assert.rejects(
    workerOn(empty).dispatch('getHealth', []),
    isWorkerError(0, 'network')
  );
  const dead = { fetch: () => Promise.reject(new Error('boom')) };
  await assert.rejects(workerOn(dead).dispatch('getHealth', []), isWorkerError(0, 'network'));
  // the message is the one sentence for a failed load of the data
  // (site/local/errors.js, LOAD_FAILED_LINE)
  await assert.rejects(
    workerOn(empty).dispatch('getHealth', []),
    (err) => err.message === 'The data files could not be loaded. Try again.'
  );
  // the other functions say the set is not there
  await assert.rejects(workerOn(empty).dispatch('getMeta', []), isWorkerError(503, 'no_data'));
});

test('getMeta carries the index, and stale follows the built date', async () => {
  const fixedNow = Date.parse('2026-12-22T12:00:00Z');
  const fresh = await makeSet({
    indexExtra: { built_at: new Date(fixedNow - 60 * 60 * 1000).toISOString() },
  });
  const meta = await workerOn(fresh.server, { now: () => fixedNow }).dispatch('getMeta', []);
  assert.equal(meta.built_at, new Date(fixedNow - 60 * 60 * 1000).toISOString());
  assert.equal(meta.stale, false);
  assert.equal(meta.cve_count, 5);
  assert.equal(meta.refreshing, false);
  assert.equal(meta.last_refresh_error, null);
  assert.deepEqual(meta.limits, { max_cves: 10000 });
  assert.deepEqual(meta.defaults, { cvss_threshold: 6.0, epss_threshold: 0.2, cvss_version: 3 });
  assert.equal(typeof meta.notice, 'string');

  const old = await makeSet({
    indexExtra: { built_at: new Date(fixedNow - 49 * 60 * 60 * 1000).toISOString() },
  });
  const oldMeta = await workerOn(old.server, { now: () => fixedNow }).dispatch('getMeta', []);
  assert.equal(oldMeta.stale, true);
});

test('getOverview answers the operation file, and guards the period', async () => {
  const { server } = await makeSet();
  const worker = workerOn(server);
  assert.deepEqual(await worker.dispatch('getOverview', ['week']), OVERVIEW);
  // two calls at the same time load it once
  const [a, b] = await Promise.all([
    worker.dispatch('getOverview', ['week']),
    worker.dispatch('getOverview', ['week']),
  ]);
  assert.deepEqual(a, OVERVIEW);
  assert.deepEqual(b, OVERVIEW);
  assert.equal(server.seen.filter((r) => r.url.includes('overview-week.')).length, 1);
  await assert.rejects(worker.dispatch('getOverview', ['decade']), isWorkerError(422, 'validation'));
  // the set has no day and no month file: 503 no_data, as the API does
  await assert.rejects(worker.dispatch('getOverview', ['day']), isWorkerError(503, 'no_data'));
  await assert.rejects(worker.dispatch('getOverview', ['month']), isWorkerError(503, 'no_data'));
});

test('getEnvironment answers the environment file as it stands', async () => {
  const { server } = await makeSet();
  assert.deepEqual(await workerOn(server).dispatch('getEnvironment', []), ENVIRONMENT);
});

test('getProducts searches the product list like the backend does', async () => {
  const { server } = await makeSet();
  const worker = workerOn(server);
  const found = await worker.dispatch('getProducts', ['widget', 20]);
  assert.deepEqual(found, {
    products: [{ id: 'acme:widget', vendor: 'acme', product: 'widget', cves: 2 }],
  });
  // the same number of CVEs: by id, cut at the limit
  const cut = await worker.dispatch('getProducts', ['aa', 1]);
  assert.deepEqual(cut.products.map((p) => p.id), ['aa:one']);
  // a wrong limit falls back to 20
  const zero = await worker.dispatch('getProducts', ['aa', 0]);
  assert.equal(zero.products.length, 2);
  // the guards on q
  await assert.rejects(worker.dispatch('getProducts', ['a', 20]), isWorkerError(422, 'validation'));
  await assert.rejects(
    worker.dispatch('getProducts', ['x'.repeat(65), 20]),
    isWorkerError(422, 'validation')
  );
  await assert.rejects(worker.dispatch('getProducts', [42, 20]), isWorkerError(422, 'validation'));
  // a word that finds nothing
  assert.deepEqual(await worker.dispatch('getProducts', ['zzz', 20]), { products: [] });
});

test('getProducts hands the joined groups of the environment to the search', async () => {
  // A small set: the product list with the names of one `same` group and an
  // environment file that holds the group with its count.
  const productsBytes = new TextEncoder().encode(
    'sudo_project:sudo\t9\ntodd_miller:sudo\t3\nsudo:sudo\t4\nacme:widget\t2\n'
  );
  const environmentBytes = new TextEncoder().encode(
    JSON.stringify({
      products: [],
      joined: {
        version: 1,
        joined: [{ id: 'sudo_project:sudo', same: ['todd_miller:sudo', 'sudo:sudo'], cves: 12 }],
      },
    })
  );
  const indexFiles = {
    'products.5555555555555555.txt': {
      bytes: productsBytes.length,
      sha256: await sha256Hex(productsBytes),
    },
    'environment.6666666666666666.json': {
      bytes: environmentBytes.length,
      sha256: await sha256Hex(environmentBytes),
    },
  };
  const files = new Map();
  files.set('index.json', buildIndex(indexFiles));
  files.set('products.5555555555555555.txt', productsBytes);
  files.set('environment.6666666666666666.json', environmentBytes);
  const worker = workerOn(memoryServer(files));
  // the group is one hit, with the count of the whole group and the other names
  const found = await worker.dispatch('getProducts', ['sudo', 20]);
  assert.deepEqual(found.products, [
    {
      id: 'sudo_project:sudo',
      vendor: 'sudo_project',
      product: 'sudo',
      cves: 12,
      also: ['todd_miller:sudo', 'sudo:sudo'],
    },
  ]);
  // also found by a name that is not the id
  const byMember = await worker.dispatch('getProducts', ['todd miller', 20]);
  assert.deepEqual(byMember.products.map((p) => p.id), ['sudo_project:sudo']);
  // a set without the environment file searches without groups
  const files2 = new Map();
  files2.set('index.json', buildIndex({ 'products.5555555555555555.txt': indexFiles['products.5555555555555555.txt'] }));
  files2.set('products.5555555555555555.txt', productsBytes);
  const worker2 = workerOn(memoryServer(files2));
  const plain = await worker2.dispatch('getProducts', ['sudo', 20]);
  assert.deepEqual(plain.products.map((p) => p.id), ['sudo_project:sudo', 'sudo:sudo', 'todd_miller:sudo']);
  // a malformed joined file is an error, like the lookup's
  const badBytes = new TextEncoder().encode(JSON.stringify({ products: [], joined: 3 }));
  const files3 = new Map();
  files3.set(
    'index.json',
    buildIndex({
      'products.5555555555555555.txt': indexFiles['products.5555555555555555.txt'],
      'environment.6666666666666666.json': { bytes: badBytes.length, sha256: await sha256Hex(badBytes) },
    })
  );
  files3.set('products.5555555555555555.txt', productsBytes);
  files3.set('environment.6666666666666666.json', badBytes);
  const worker3 = workerOn(memoryServer(files3));
  await assert.rejects(worker3.dispatch('getProducts', ['sudo', 20]), isWorkerError(422, 'validation'));
});

test('score answers the table, in request order, with invalid and summary', async () => {
  const { server } = await makeSet();
  const worker = workerOn(server);
  const answer = await worker.dispatch('score', [
    ['CVE-2024-0001', 'CVE-2024-0004', 'nope', 'CVE-2024-0001'],
    null,
  ]);
  assert.deepEqual(Object.keys(answer), ['meta', 'summary', 'invalid', 'results']);
  assert.deepEqual(answer.results.map((r) => r.cve), ['CVE-2024-0001', 'CVE-2024-0004']);
  assert.deepEqual(answer.invalid, ['NOPE']);
  assert.deepEqual(answer.summary, {
    submitted: 2,
    'P1+': 1,
    P1: 0,
    P2: 0,
    P3: 0,
    P4: 0,
    Unscored: 1,
  });
  assert.deepEqual(answer.meta, {
    built_at: '2026-12-22T09:31:45Z',
    epss_date: '2026-12-21',
    cvss_threshold: 6.0,
    epss_threshold: 0.2,
    cvss_version: 3,
  });
  const first = answer.results[0];
  assert.equal(first.priority, 'P1+');
  assert.equal(first.reason, 'Listed in CISA KEV: attackers are known to use it');
  assert.equal(first.status, 'ok');
  assert.deepEqual(first.cvss, {
    score: 9.8,
    version: '3.1',
    severity: 'CRITICAL',
    vector: null,
    source: null,
  });
  assert.deepEqual(first.epss, { score: 0.9, percentile: 0.99 });
  assert.deepEqual(first.kev, {
    added: '2024-01-01',
    due: '2024-01-22',
    ransomware: true,
    name: 'Acme Widget RCE',
  });
  assert.equal(first.vendor, 'acme');
  assert.equal(first.product, 'widget');
  assert.equal(first.published, null);
  const second = answer.results[1];
  assert.equal(second.priority, 'Unscored');
  assert.equal(second.reason, 'CVSS and EPSS score missing');
  assert.equal(second.cvss, null);
  assert.equal(second.epss, null);
});

test('score answers the facts the findings read, like the lookup does', async () => {
  // the environment sends the CVE ids of a repo to /score: its findings need
  // the priority, the facts and the epss of every result, so the score
  // carries the same facts the lookup gives for this CVE
  const { server } = await makeSet();
  const worker = workerOn(server);
  const answer = await worker.dispatch('score', [['CVE-2024-0001'], null]);
  assert.equal(answer.results[0].priority, 'P1+');
  assert.deepEqual(answer.results[0].epss, { score: 0.9, percentile: 0.99 });
  assert.deepEqual(answer.results[0].facts, {
    kev: true,
    automatable: false,
    impact: 'partial',
    estimated: [],
    network: false,
    weakness: 'CWE-89',
    exploit: null,
  });
});

test('score works the priority out at the thresholds asked', async () => {
  const { server } = await makeSet();
  const worker = workerOn(server);
  const answer = await worker.dispatch('score', [
    ['CVE-2024-0002'],
    { cvss_threshold: 8.0, epss_threshold: 0.05 },
  ]);
  assert.equal(answer.results[0].priority, 'P3');
  assert.equal(answer.results[0].reason, 'CVSS 5.5 is below 8.0, but EPSS 15% meets 5%');
  assert.equal(answer.meta.cvss_threshold, 8.0);
  assert.equal(answer.meta.epss_threshold, 0.05);
  // a wrong threshold is refused
  await assert.rejects(
    worker.dispatch('score', [['CVE-2024-0002'], { cvss_threshold: 'x' }]),
    isWorkerError(422, 'validation')
  );
});

test('score over the limit is too_many_cves, as the API says', async () => {
  const { server } = await makeSet();
  const worker = workerOn(server);
  const ids = [];
  for (let i = 1; i <= 10000; i++) ids.push('CVE-2024-' + String(i).padStart(4, '0'));
  ids.push('CVE-2025-0001');
  await assert.rejects(worker.dispatch('score', [ids, null]), isWorkerError(413, 'too_many_cves'));
});

test('getDetail opens one CVE and leaves modified out', async () => {
  const { server } = await makeSet();
  const worker = workerOn(server);
  const detail = await worker.dispatch('getDetail', ['CVE-2024-0001', null]);
  assert.equal(detail.cve, 'CVE-2024-0001');
  assert.equal(detail.priority, 'P1+');
  assert.equal(detail.description, 'Acme widget remote code execution.');
  assert.equal(detail.published, '2024-01-02T00:00:00');
  assert.equal(detail.cvss.vector, 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H');
  assert.equal(detail.cvss.source, 'nvd@nist.gov');
  assert.equal('modified' in detail, false, 'the files do not hold modified');
  // the facts ride along: the panel reads the "Public exploit"
  // fact from them; this row has no bit, so the fact is null, never false
  assert.equal(detail.facts.exploit, null);
  // the thresholds work the priority out, as in a list
  const other = await worker.dispatch('getDetail', [
    'CVE-2024-0002',
    { cvss_threshold: 8.0, epss_threshold: 0.05 },
  ]);
  assert.equal(other.priority, 'P3');
  // unknown and malformed
  await assert.rejects(worker.dispatch('getDetail', ['CVE-2024-8888', null]), isWorkerError(404, 'not_found'));
  await assert.rejects(worker.dispatch('getDetail', ['nope', null]), isWorkerError(422, 'validation'));
});

test('lookup answers the systems, with the index count of without_products', async () => {
  const { server } = await makeSet();
  const worker = workerOn(server);
  const answer = await worker.dispatch('lookup', [
    [{ ref: 't1', products: ['acme:widget', 'no:such'], version: '1.0' }],
    { facts: true, thresholds: null },
  ]);
  assert.deepEqual(Object.keys(answer), ['meta', 'systems', 'results']);
  assert.equal(answer.meta.without_products, 102817);
  const system = answer.systems[0];
  assert.deepEqual(system.unknown_products, ['no:such']);
  assert.equal(system.not_affected, 0);
  assert.equal(system.version_form, 'ok');
  assert.equal(system.version_example, null);
  assert.equal(system.version_where, null);
  assert.equal(system.version_used, null);
  assert.deepEqual(system.update, {
    version: '2.0',
    later_than: false,
    repairs: 1,
    maybe: 0,
    of: 1,
    own: 0,
    own_urgent: 0,
  });
  assert.equal(system.near, null);
  assert.deepEqual(system.affected, [
    {
      cve: 'CVE-2024-0002',
      fixed_in: '2.0',
      last_affected: null,
      repaired_by: { update: true, near: false },
    },
  ]);
  assert.deepEqual(system.maybe, [{ cve: 'CVE-2024-0001', why: 'platform', fixed_in: null }]);
  // the results in rank order, with the facts the page reads
  assert.deepEqual(answer.results.map((r) => r.cve), ['CVE-2024-0001', 'CVE-2024-0002']);
  assert.deepEqual(answer.results[0].facts, {
    kev: true,
    automatable: false,
    impact: 'partial',
    estimated: [],
    network: false,
    weakness: 'CWE-89',
    exploit: null,
  });
  assert.equal(answer.results[1].facts.weakness, null);
});

test('lookup without facts and with an unknown product only', async () => {
  const { server } = await makeSet();
  const worker = workerOn(server);
  const answer = await worker.dispatch('lookup', [
    [{ ref: 't1', products: ['no:such'], version: null }],
    { facts: false, thresholds: null },
  ]);
  const system = answer.systems[0];
  assert.deepEqual(system.unknown_products, ['no:such']);
  assert.deepEqual(system.affected, []);
  assert.deepEqual(system.maybe, []);
  assert.equal(system.update, null);
  assert.equal(system.near, null);
  assert.deepEqual(answer.results, []);
  // a wrong system is refused
  await assert.rejects(worker.dispatch('lookup', [[{ ref: 1 }], null]), isWorkerError(422, 'validation'));
  await assert.rejects(
    worker.dispatch('lookup', [Array.from({ length: 101 }, (_, i) => ({ ref: 's' + i, products: [] })), null]),
    isWorkerError(422, 'validation')
  );
});

test('the first page loads only the index and the overview', async () => {
  const { server } = await makeSet();
  const worker = workerOn(server);
  await worker.dispatch('getHealth', []);
  await worker.dispatch('getMeta', []);
  await worker.dispatch('getOverview', ['week']);
  const names = server.seen.map((r) => r.url.replace(/^.*set\.test\//, ''));
  assert.deepEqual(names, ['index.json', NAMES.overviewWeek]);
});

test('the core tables load once at the first need, and two calls load once', async () => {
  const { server } = await makeSet();
  const slowFetch = async (url, init) => {
    if (String(url).endsWith(NAMES.scores)) {
      await new Promise((resolve) => setTimeout(resolve, 30));
    }
    return server.fetch(url, init);
  };
  const worker = createWorker({ fetch: slowFetch, baseUrl: BASE });
  const ids = [['CVE-2024-0001', 'CVE-2024-0002'], null];
  const [a, b] = await Promise.all([worker.dispatch('score', ids), worker.dispatch('score', ids)]);
  assert.deepEqual(a.results.map((r) => r.cve), b.results.map((r) => r.cve));
  // one load of every core file, then the second call stays on them
  for (const name of [NAMES.scores, NAMES.namesBin, NAMES.namesTxt, NAMES.weakness, NAMES.kev]) {
    assert.equal(
      server.seen.filter((r) => r.url.endsWith(name)).length,
      1,
      name + ' was loaded more than once'
    );
  }
  const again = await worker.dispatch('score', ids);
  assert.deepEqual(again.results.map((r) => r.cve), a.results.map((r) => r.cve));
  for (const name of [NAMES.scores, NAMES.namesBin]) {
    assert.equal(server.seen.filter((r) => r.url.endsWith(name)).length, 1, name + ' loaded again');
  }
});

test('a failed load is not remembered: the next call tries again', async () => {
  const { server } = await makeSet();
  let failScores = true;
  let scoreAttempts = 0;
  const flakyFetch = async (url, init) => {
    if (String(url).endsWith(NAMES.scores)) {
      scoreAttempts += 1;
      if (failScores) return new Response(null, { status: 500 });
    }
    return server.fetch(url, init);
  };
  const worker = createWorker({ fetch: flakyFetch, baseUrl: BASE, retryWait: 0 });
  const ids = [['CVE-2024-0001'], null];
  await assert.rejects(worker.dispatch('score', ids), isWorkerError(0, 'network'));
  failScores = false;
  const answer = await worker.dispatch('score', ids);
  assert.deepEqual(answer.results.map((r) => r.cve), ['CVE-2024-0001']);
  // The scores file was asked for three times: the first call asked twice in a
  // row (the 500 and the one more ask), the failure was not kept, and the
  // second call asked once and got the file.
  assert.equal(scoreAttempts, 3);
});

test('a new set while the page is open: every table loads again, no mixing', async () => {
  const { server, indexFiles } = await makeSet();
  const worker = workerOn(server);
  const before = await worker.dispatch('score', [['CVE-2024-0002'], null]);
  assert.equal(before.results[0].cvss.score, 5.5);

  // The new day's set: the scores and the c/ part carry new names and the
  // scores hold a new value; the old names are gone from the server.
  const v2Rows = scoreRows();
  v2Rows[1].cvss10 = 98;
  const v2Scores = buildScores(v2Rows);
  const v2C = buildCvePart(C_PART);
  const v2Names = {
    scores: 'scores.aaaaaaaaaaaaaaaa.bin',
    cPart: 'c/000.bbbbbbbbbbbbbbbb.json',
  };
  const nextFiles = {};
  for (const [name, entry] of Object.entries(indexFiles)) {
    if (name === NAMES.scores || name === NAMES.cPart) continue;
    nextFiles[name] = entry;
  }
  nextFiles[v2Names.scores] = { bytes: v2Scores.length, sha256: await sha256Hex(v2Scores) };
  nextFiles[v2Names.cPart] = { bytes: v2C.length, sha256: await sha256Hex(v2C) };
  server.put('index.json', buildIndex(nextFiles, { counts: COUNTS }));
  server.put(v2Names.scores, v2Scores);
  server.put(v2Names.cPart, v2C);
  server.remove(NAMES.scores);
  server.remove(NAMES.cPart);

  // The detail asks for the old c/ part name: it is gone, the reader finds
  // the new one, and the call answers again from the new set.
  const detail = await worker.dispatch('getDetail', ['CVE-2024-0002', null]);
  assert.equal(detail.cvss.score, 9.8, 'the answer comes from the new scores');
  assert.equal(detail.priority, 'P2');
  // the new scores file was fetched once; an unchanged file is asked for once
  // per set (the cache of the browser answers, the worker keeps no second store)
  assert.equal(server.seen.filter((r) => r.url.endsWith(v2Names.scores)).length, 1);
  assert.equal(server.seen.filter((r) => r.url.endsWith(NAMES.namesBin)).length, 2);
  // and the next call stands on the new set alone
  const after = await worker.dispatch('score', [['CVE-2024-0002'], null]);
  assert.equal(after.results[0].cvss.score, 9.8);
  assert.equal(server.seen.filter((r) => r.url.endsWith(NAMES.scores)).length, 1, 'the old scores was fetched again');
});

test('no request holds a CVE, a product, a version, a search text or a count', async () => {
  const { server, indexFiles } = await makeSet();
  const worker = workerOn(server);
  // every function runs while every request is watched
  await worker.dispatch('getHealth', []);
  await worker.dispatch('getMeta', []);
  await worker.dispatch('getEnvironment', []);
  await worker.dispatch('getOverview', ['week']);
  await worker.dispatch('getProducts', ['widget', 5]);
  await worker.dispatch('score', [['CVE-2024-0001', 'CVE-2024-0004'], null]);
  await worker.dispatch('lookup', [[{ ref: 't1', products: ['acme:widget'], version: '1.0' }], { facts: true }]);
  await worker.dispatch('getDetail', ['CVE-2024-0001', null]);
  assert.ok(server.seen.length > 8, 'the run asked for files');
  for (const { url, method } of server.seen) {
    assert.equal(method, 'GET');
    const asked = decodeURIComponent(new URL(url).pathname).replace(/^\/+/, '');
    assert.ok(asked === 'index.json' || indexFiles[asked], 'not a name of the index: ' + asked);
    assert.ok(!url.includes('?') && !url.includes('#'), 'an address with a query or a fragment: ' + url);
    assert.ok(!/CVE-/i.test(asked), 'a CVE id in an address: ' + asked);
  }
});

// --- the progress of the loads ---------------------------------------------
//
// The worker adds up the files it loads at this moment and tells the sum at
// most every 100 ms, and one null when nothing loads any more, also after an
// error or a cancel. The fetch below answers in pieces the test lets out by
// hand, and the clock is named from outside, so every post is watched in
// order.

// A fetch stand-in over a Map of name to bytes whose answers stream in pieces
// the test pumps: every ask gets a gate, held by its name.
function gatedServer(files) {
  const gates = [];
  const seen = [];
  async function fetchImpl(url, init = {}) {
    seen.push({ url: String(url), method: init.method || 'GET' });
    let pathname = null;
    try {
      pathname = decodeURIComponent(new URL(String(url)).pathname).replace(/^\/+/, '');
    } catch {
      pathname = null;
    }
    const bytes = pathname !== null ? files.get(pathname) : undefined;
    if (bytes === undefined) return new Response(null, { status: 404 });
    let controller = null;
    const stream = new ReadableStream({
      start(c) {
        controller = c;
      },
    });
    gates.push({ pathname, bytes, controller, at: 0 });
    return new Response(stream, { headers: { 'content-type': 'application/octet-stream' } });
  }
  const gateOf = (name) => {
    const gate = gates.find((g) => g.pathname === name);
    assert.ok(gate, 'no ask went out for ' + name);
    return gate;
  };
  return {
    fetch: fetchImpl,
    seen,
    gateOf,
    pump(name, sizes) {
      const gate = gateOf(name);
      for (const size of sizes) {
        gate.controller.enqueue(gate.bytes.subarray(gate.at, gate.at + size));
        gate.at += size;
      }
    },
    close(name) {
      gateOf(name).controller.close();
    },
  };
}

// One turn of the event loop, so every promise chain of the worker has run.
const flush = () => new Promise((resolve) => setTimeout(resolve, 0));

// The hand-made set of the progress: an index, an overview file and an
// environment file, nothing else the two asks need.
async function progressSet() {
  const data = new Map();
  data.set(NAMES.overviewWeek, jsonBytes(OVERVIEW));
  data.set(NAMES.environment, jsonBytes(ENVIRONMENT));
  const indexFiles = {};
  for (const [name, bytes] of data) {
    indexFiles[name] = { bytes: bytes.length, sha256: await sha256Hex(bytes) };
  }
  data.set('index.json', buildIndex(indexFiles));
  return data;
}

test('the worker tells the progress of one file in pieces, at most every 100 ms', async () => {
  const data = await progressSet();
  const server = gatedServer(data);
  const clock = { t: 0 };
  const told = [];
  const worker = createWorker({
    fetch: server.fetch,
    baseUrl: BASE,
    now: () => clock.t,
    onProgress: (p) => told.push(p),
  });
  const weekTotal = data.get(NAMES.overviewWeek).length;
  const done = worker.dispatch('getOverview', ['week']);
  await flush();
  assert.deepEqual(told, [{ loaded: 0, total: 0, files: 1 }], 'the load starts with the index');
  server.pump('index.json', [data.get('index.json').length]);
  server.close('index.json');
  await flush();
  // the index landed: its load ends with a null, and the overview read starts
  // its own load at once
  assert.deepEqual(told.slice(1), [null, { loaded: 0, total: 0, files: 1 }]);
  // the pieces inside the 100 ms limit tell nothing, because the clock is 0
  server.pump(NAMES.overviewWeek, [10, 10]);
  await flush();
  assert.equal(told.length, 3, 'a piece inside the limit tells nothing');
  clock.t = 100;
  server.pump(NAMES.overviewWeek, [20]);
  await flush();
  assert.deepEqual(told.at(-1), { loaded: 40, total: weekTotal, files: 1 });
  assert.equal(told.length, 4);
  clock.t = 150;
  server.pump(NAMES.overviewWeek, [5]);
  await flush();
  assert.equal(told.length, 4, 'still inside the limit');
  clock.t = 250;
  server.pump(NAMES.overviewWeek, [weekTotal - 35]);
  server.close(NAMES.overviewWeek);
  // the read settles on its own turn (the checksum runs outside the loop),
  // so the end of the load is watched after the answer, not after a flush
  await done;
  assert.equal(told.at(-1), null, 'the load ends with a null');
  assert.deepEqual(told.at(-2), { loaded: weekTotal, total: weekTotal, files: 1 });
  assert.equal(told.length, 6);
});

test('two files at once are added up, and a finished file still counts', async () => {
  const data = await progressSet();
  const server = gatedServer(data);
  const clock = { t: 0 };
  const told = [];
  const worker = createWorker({
    fetch: server.fetch,
    baseUrl: BASE,
    now: () => clock.t,
    onProgress: (p) => told.push(p),
  });
  const envDone = worker.dispatch('getEnvironment', []);
  const weekDone = worker.dispatch('getOverview', ['week']);
  await flush();
  const envTotal = data.get(NAMES.environment).length;
  const weekTotal = data.get(NAMES.overviewWeek).length;
  server.pump('index.json', [data.get('index.json').length]);
  server.close('index.json');
  await flush();
  // both file reads are out. The first pieces fall inside the limit and tell
  // nothing, but they fill the sums; the piece at the clock's 100 posts the
  // two files added up.
  server.pump(NAMES.overviewWeek, [30]);
  server.pump(NAMES.environment, [20]);
  await flush();
  clock.t = 100;
  server.pump(NAMES.overviewWeek, [5]);
  await flush();
  // both files count while the two run: the post of the piece at the
  // clock's 100 adds the two pieces up against the two sizes
  const both = told.find((p) => p && p.files === 2 && p.loaded === 55);
  assert.ok(both, 'both files count at once: ' + JSON.stringify(told));
  assert.equal(both.total, envTotal + weekTotal, 'the total is the sum of the two sizes');
  // the environment finishes at the clock's 200: its whole size counts as
  // loaded while the overview still runs
  clock.t = 200;
  server.pump(NAMES.environment, [envTotal - 20]);
  server.close(NAMES.environment);
  await flush();
  const counted = told.find((p) => p && p.loaded === envTotal + 35);
  assert.ok(counted, 'the finished file still counts: ' + JSON.stringify(told));
  assert.equal(counted.total, envTotal + weekTotal);
  clock.t = 300;
  server.pump(NAMES.overviewWeek, [weekTotal - 35]);
  server.close(NAMES.overviewWeek);
  // the settles run on their own turns (the checksums run outside the loop),
  // so the end of the load is watched after the answers, not after a flush
  await Promise.all([envDone, weekDone]);
  assert.equal(told.at(-1), null, 'the load ends with a null');
  // the last post before the null is the whole load, complete
  const lastPost = told.at(-2);
  assert.equal(lastPost.loaded, envTotal + weekTotal);
  assert.equal(lastPost.total, envTotal + weekTotal);
  // the sums never step back and loaded never passes total
  let peak = 0;
  for (const p of told) {
    if (!p) continue;
    assert.ok(p.loaded <= p.total, 'loaded passed total: ' + JSON.stringify(p));
    assert.ok(p.total >= peak, 'the total went down: ' + JSON.stringify(p));
    peak = p.total;
  }
});

test('a cached file never counts', async () => {
  const data = await progressSet();
  const server = gatedServer(data);
  const told = [];
  const cache = new Map([[NAMES.overviewWeek, data.get(NAMES.overviewWeek)]]);
  const worker = createWorker({
    fetch: server.fetch,
    baseUrl: BASE,
    cache,
    now: () => 0,
    onProgress: (p) => told.push(p),
  });
  const done = worker.dispatch('getOverview', ['week']);
  await flush();
  server.pump('index.json', [data.get('index.json').length]);
  server.close('index.json');
  await flush();
  await done;
  assert.equal(
    told.some((p) => p && p.total > 0),
    false,
    'the cached file puts no bytes in the sums'
  );
  assert.equal(told.at(-1), null);
  assert.equal(
    server.seen.filter((r) => r.url.endsWith(NAMES.overviewWeek)).length,
    0,
    'the cache held the file: no ask went out'
  );
});

test('an error ends the load with a null, and a late piece tells nothing', async () => {
  const data = await progressSet();
  // the environment file is wrong: the same length, a wrong checksum
  const wrong = new Uint8Array(data.get(NAMES.environment));
  wrong[wrong.length - 1] ^= 0xff;
  data.set(NAMES.environment, wrong);
  const server = gatedServer(data);
  const told = [];
  const worker = createWorker({
    fetch: server.fetch,
    baseUrl: BASE,
    now: () => 0,
    onProgress: (p) => told.push(p),
  });
  const envDone = worker.dispatch('getEnvironment', []);
  // the failure is watched below; the handler goes on now, so the rejection
  // is never an unhandled one on the way
  envDone.catch(() => {});
  const weekDone = worker.dispatch('getOverview', ['week']);
  await flush();
  server.pump('index.json', [data.get('index.json').length]);
  server.close('index.json');
  await flush();
  server.pump(NAMES.environment, [data.get(NAMES.environment).length]);
  server.close(NAMES.environment);
  // the settle of the failed read runs on its own turn (the checksum runs
  // outside the loop), so the null is watched after the answer
  await assert.rejects(envDone);
  assert.equal(told.at(-1), null, 'the error ends the load at once');
  const before = told.length;
  // the overview is still loading: its pieces and its end tell nothing more,
  // so a failed load never brings the bar back
  server.pump(NAMES.overviewWeek, [10]);
  await flush();
  assert.equal(told.length, before, 'a late piece of a failed load tells nothing');
  server.pump(NAMES.overviewWeek, [data.get(NAMES.overviewWeek).length - 10]);
  server.close(NAMES.overviewWeek);
  await flush();
  assert.equal(told.length, before, 'nor does its end');
  await weekDone;
});

test('a cancelled read ends the load with a null', async () => {
  const told = [];
  const worker = createWorker({
    fetch: () => {
      const err = new Error('The operation was aborted.');
      err.name = 'AbortError';
      return Promise.reject(err);
    },
    baseUrl: BASE,
    now: () => 0,
    onProgress: (p) => told.push(p),
  });
  await assert.rejects(worker.dispatch('getHealth', []));
  assert.deepEqual(told, [{ loaded: 0, total: 0, files: 1 }, null]);
});

test('the one sentence of a failed load of the data', () => {
  assert.equal(LOAD_FAILED_LINE, 'The data files could not be loaded. Try again.');
  assert.equal(
    OFFLINE_LINE,
    'The data files could not be loaded. Your systems are safe in this browser.'
  );
});

test('splitAnswer sends the rows in parts and keeps the answer whole', () => {
  const rows = Array.from({ length: 5000 }, (_, i) => ({ cve: 'CVE-2024-' + i }));
  const answer = { meta: { built_at: 'x' }, summary: { submitted: 5000 }, invalid: [], results: rows };
  const parts = splitAnswer(7, answer, 2000);
  assert.equal(parts.length, 3);
  assert.equal(parts[0].part.total, 3);
  assert.equal(parts[0].part.index, 0);
  assert.equal('results' in parts[0].data, false, 'the shell holds no results');
  assert.deepEqual(parts[0].data.meta, answer.meta);
  assert.deepEqual(parts[0].rows, rows.slice(0, 2000));
  assert.equal(parts[1].data, null);
  assert.deepEqual(parts[2].rows, rows.slice(4000));
  // the reassembly gives the answer back, whole
  const shell = parts[0].data;
  const all = [];
  for (const part of parts) all.push(...part.rows);
  shell.results = all;
  assert.deepEqual(shell, answer);
  // a small answer stays one message
  const one = splitAnswer(8, { meta: null, results: rows.slice(0, 10) }, 2000);
  assert.equal(one.length, 1);
  assert.deepEqual(one[0], { id: 8, ok: true, data: { meta: null, results: rows.slice(0, 10) } });
});
