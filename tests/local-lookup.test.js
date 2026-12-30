// The local lookup (site/local/lookup.js): the 300 update cases of cases.json
// through updateNearFromRows, and the whole answer of POST /lookup over a
// hand-made export: affected, maybe with why, not_affected, unknown_products,
// the version form, update, near, repaired_by, the rejected CVEs left out, the
// bucket cache, the request shape and the limits. Every product file here is
// built in memory; no test touches the network.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import crypto from 'node:crypto';

import { createDataFiles } from '../site/local/files.js';
import { createLookup, parseJoined, widenProducts } from '../site/local/lookup.js';
import { parseScores } from '../site/local/scores.js';
import { LocalError, ERROR_CODES } from '../site/local/errors.js';
import { memoryServer, buildScores, buildIndex, sha256Hex, NO_EPSS, NO_PERCENTILE } from './fixtures/local/bins.mjs';

const fixture = JSON.parse(
  readFileSync(new URL('./fixtures/local/cases-versions-updates.json', import.meta.url), 'utf8')
);
const joinedFixture = JSON.parse(
  readFileSync(new URL('./fixtures/local/cases-joined.json', import.meta.url), 'utf8')
);

const enc = new TextEncoder();
const BASE = 'https://lookup.test/';

// The bucket a product id lands in: the first two hex of the sha1 of its text.
function bucketOf(productId) {
  return crypto.createHash('sha1').update(Buffer.from(productId, 'utf8')).digest('hex').slice(0, 2);
}

// A hand-made export: products is a Map of product id to rows. It writes
// products.txt, one p/ bucket file per bucket and an index.json that checks,
// and returns the reader, the in-memory server (with its request log) and the
// index.
async function makeExport(products, { indexExtra = {} } = {}) {
  let productsTxt = '';
  for (const [pid, rows] of products) productsTxt += pid + '\t' + rows.length + '\n';
  const productsBytes = enc.encode(productsTxt);
  const productsName = 'products.0000000000000000.txt';

  const byBucket = new Map();
  for (const [pid, rows] of products) {
    const b = bucketOf(pid);
    if (!byBucket.has(b)) byBucket.set(b, {});
    byBucket.get(b)[pid] = rows;
  }

  const contents = new Map([[productsName, productsBytes]]);
  const fileIndex = {};
  fileIndex[productsName] = { bytes: productsBytes.length, sha256: await sha256Hex(productsBytes) };
  let bi = 0;
  for (const [b, prods] of byBucket) {
    const name = 'p/' + b + '.' + String(bi++).padStart(16, '0') + '.json';
    const bytes = enc.encode(JSON.stringify(prods));
    contents.set(name, bytes);
    fileIndex[name] = { bytes: bytes.length, sha256: await sha256Hex(bytes) };
  }
  contents.set('index.json', buildIndex(fileIndex, indexExtra));
  const server = memoryServer(contents);
  const files = createDataFiles({ fetch: server.fetch, baseUrl: BASE });
  const index = await files.loadIndex();
  return { server, files, index, contents, fileIndex };
}

// A row of the shape the product files hold.
function row(cve, fields = {}) {
  return {
    cve,
    version: fields.version ?? '',
    version_update: fields.version_update ?? '',
    start: fields.start ?? '',
    start_incl: fields.start_incl ?? false,
    end: fields.end ?? '',
    end_incl: fields.end_incl ?? false,
    platform: fields.platform ?? false,
  };
}

const fmtU = (u) =>
  u === null ? 'null' : u.version + '/' + (u.later_than ? 'T' : 'F') + '/' + u.repairs + '/' + u.maybe + '/' + u.of;

test('every update case of cases.json agrees through updateNearFromRows', () => {
  const { updateNearFromRows } = createLookup({ files: { getText: async () => '' } });
  const cases = fixture.updates.cases;
  assert.equal(cases.length, 300);
  for (const cs of cases) {
    const got = updateNearFromRows(cs.version, cs.rows);
    const label = JSON.stringify({ version: cs.version, rows: cs.rows.length });
    assert.deepEqual(got.update, cs.update, 'update of ' + label + ' got ' + fmtU(got.update) + ' want ' + fmtU(cs.update));
    assert.deepEqual(got.near, cs.near, 'near of ' + label + ' got ' + fmtU(got.near) + ' want ' + fmtU(cs.near));
  }
});

test('the answer of one system, field by field', async () => {
  const products = new Map([
    [
      'test:web',
      [
        row('CVE-2024-0001', { start: '1.0.0', start_incl: true, end: '2.0.0', end_incl: false }),
        row('CVE-2024-0002', { version: '1.5' }),
        row('CVE-2024-0003', { version: '-' }),
        row('CVE-2024-0004', { platform: true }),
        row('CVE-2024-0005', { start: '1.0.0', start_incl: true, end: '3.0.0', end_incl: false, version_update: '2.0' }),
        row('CVE-2024-0006', { start: '3.0.0', start_incl: true, end: '4.0.0', end_incl: false }),
        row('CVE-2024-0007', { start: '1.0.0', start_incl: true, end: '2.0.0', end_incl: false }),
      ],
    ],
  ]);
  const { files } = await makeExport(products);
  const lookup = createLookup({ files, rejectedIds: new Set(['CVE-2024-0007']) });
  const answer = await lookup.lookup([{ ref: 's1', products: ['test:web'], version: '1.5' }]);

  assert.deepEqual(Object.keys(answer), ['meta', 'systems', 'results']);
  assert.deepEqual(answer.results, []); // no table, no results
  const s = answer.systems[0];
  assert.equal(s.ref, 's1');
  assert.deepEqual(Object.keys(s), [
    'ref',
    'unknown_products',
    'not_affected',
    'version_form',
    'version_example',
    'version_where',
    'version_used',
    'update',
    'near',
    'affected',
    'maybe',
  ]);

  // The rejected CVE-2024-0007 is left out entirely: not counted as not_affected.
  assert.equal(s.not_affected, 1); // only CVE-2024-0006
  assert.deepEqual(s.unknown_products, []);
  assert.equal(s.version_form, 'ok');
  assert.equal(s.version_used, null);

  // affected: CVE-2024-0001 (fixed_in 2.0.0) and CVE-2024-0002 (no bound).
  const aff = new Map(s.affected.map((a) => [a.cve, a]));
  assert.deepEqual([...aff.keys()].sort(), ['CVE-2024-0001', 'CVE-2024-0002']);
  assert.equal(aff.get('CVE-2024-0001').fixed_in, '2.0.0');
  assert.equal(aff.get('CVE-2024-0001').last_affected, null);
  assert.equal(aff.get('CVE-2024-0002').fixed_in, null);
  assert.equal(aff.get('CVE-2024-0002').last_affected, null);

  // maybe: CVE-2024-0003 (version), CVE-2024-0004 (platform), CVE-2024-0005 (update).
  const may = new Map(s.maybe.map((m) => [m.cve, m]));
  assert.deepEqual([...may.keys()].sort(), ['CVE-2024-0003', 'CVE-2024-0004', 'CVE-2024-0005']);
  assert.equal(may.get('CVE-2024-0003').why, 'version');
  assert.equal(may.get('CVE-2024-0004').why, 'platform');
  assert.equal(may.get('CVE-2024-0005').why, 'update');

  // update: the only candidate above 1.5 is the end 2.0.0 of CVE-2024-0001,
  // which repairs it and the exact 1.5 of CVE-2024-0002 alike.
  assert.equal(fmtU(s.update), '2.0.0/F/2/0/2');
  // near: 2.0.0 is not in the 1.5 line, so no candidate, so null.
  assert.equal(s.near, null);
  // repaired_by: both affected CVEs are repaired by the update; the near is null.
  assert.deepEqual(aff.get('CVE-2024-0001').repaired_by, { update: true, near: false });
  assert.deepEqual(aff.get('CVE-2024-0002').repaired_by, { update: true, near: false });

  // meta: the defaults of the index, without_products null.
  assert.equal(answer.meta.cvss_threshold, 6.0);
  assert.equal(answer.meta.epss_threshold, 0.2);
  assert.equal(answer.meta.cvss_version, 3);
  assert.equal(answer.meta.without_products, null);
  assert.equal(typeof answer.meta.built_at, 'string');
});

test('an unknown product is named back and the lookup goes on', async () => {
  const products = new Map([['test:web', [row('CVE-2024-0001', { version: '1.5' })]]]);
  const { files } = await makeExport(products);
  const lookup = createLookup({ files });
  const answer = await lookup.lookup([
    { ref: 's1', products: ['test:web', 'test:nope', 'test:nope', 'test:also-nope'], version: '1.5' },
  ]);
  const s = answer.systems[0];
  // asked order, deduped
  assert.deepEqual(s.unknown_products, ['test:nope', 'test:also-nope']);
  // the known product still answers
  assert.deepEqual(s.affected.map((a) => a.cve), ['CVE-2024-0001']);
});

test('the update and the near with an inclusive end and repaired_by from the near', async () => {
  const products = new Map([
    [
      'test:near',
      [
        row('CVE-2024-0020', { start: '8.0.0', start_incl: true, end: '8.0.5', end_incl: false }),
        row('CVE-2024-0021', { start: '8.0.0', start_incl: true, end: '8.5.0', end_incl: true }),
      ],
    ],
  ]);
  const { files } = await makeExport(products);
  const lookup = createLookup({ files });
  const answer = await lookup.lookup([{ ref: 's1', products: ['test:near'], version: '8.0.0' }]);
  const s = answer.systems[0];
  // update: 8.5.0/T repairs both; near: the 8.0 line holds 8.0.5/F, which
  // repairs CVE-2024-0020 and leaves CVE-2024-0021 still affected (no maybe).
  assert.equal(fmtU(s.update), '8.5.0/T/2/0/2');
  assert.equal(fmtU(s.near), '8.0.5/F/1/0/2');
  const aff = new Map(s.affected.map((a) => [a.cve, a]));
  assert.deepEqual(aff.get('CVE-2024-0020').repaired_by, { update: true, near: true });
  assert.deepEqual(aff.get('CVE-2024-0021').repaired_by, { update: true, near: false });
  // fixed_in and last_affected: exactly one of the two is set.
  assert.equal(aff.get('CVE-2024-0020').fixed_in, '8.0.5');
  assert.equal(aff.get('CVE-2024-0020').last_affected, null);
  assert.equal(aff.get('CVE-2024-0021').fixed_in, null);
  assert.equal(aff.get('CVE-2024-0021').last_affected, '8.5.0');
});

test('the version form completes a version and turns a wrong one into maybes', async () => {
  const environment = {
    products: [
      {
        cpe: ['test:win'],
        versions: {
          starts: ['10.0.20348.'],
          add: ['10.0.'],
          example: '10.0.20348.1000',
          where: 'the OS build number',
        },
      },
    ],
  };
  const products = new Map([
    [
      'test:win',
      [
        row('CVE-2024-0010', { start: '10.0.0', start_incl: true, end: '10.0.20348.1', end_incl: false }),
        row('CVE-2024-0011', { start: '10.0.0', start_incl: true, end: '10.0.20349.0', end_incl: false }),
      ],
    ],
  ]);
  const { files } = await makeExport(products);
  const lookup = createLookup({ files, environment });

  // A version the form completes: 20348.1000 becomes 10.0.20348.1000.
  const ok = await lookup.lookup([{ ref: 's1', products: ['test:win'], version: '20348.1000' }]);
  const a = ok.systems[0];
  assert.equal(a.version_form, 'ok');
  assert.equal(a.version_used, '10.0.20348.1000');
  assert.equal(a.version_example, null);
  assert.deepEqual(a.affected.map((x) => x.cve), ['CVE-2024-0011']);

  // A version the form does not fit: every CVE of the product is a maybe.
  const bad = await lookup.lookup([{ ref: 's2', products: ['test:win'], version: '2022' }]);
  const b = bad.systems[0];
  assert.equal(b.version_form, 'unknown');
  assert.equal(b.version_used, null);
  assert.equal(b.version_example, '10.0.20348.1000');
  assert.equal(b.version_where, 'the OS build number');
  assert.deepEqual(b.affected, []);
  assert.deepEqual(b.maybe.map((m) => m.cve).sort(), ['CVE-2024-0010', 'CVE-2024-0011']);
  assert.equal(b.maybe[0].why, 'version');
  assert.equal(b.update, null);
  assert.equal(b.near, null);
});

test('a null version makes every CVE a maybe and no update', async () => {
  const products = new Map([
    [
      'test:web',
      [
        row('CVE-2024-0001', { start: '1.0.0', start_incl: true, end: '2.0.0', end_incl: false }),
        row('CVE-2024-0002', { version: '1.5' }),
      ],
    ],
  ]);
  const { files } = await makeExport(products);
  const lookup = createLookup({ files });
  const answer = await lookup.lookup([{ ref: 's1', products: ['test:web'], version: null }]);
  const s = answer.systems[0];
  assert.deepEqual(s.affected, []);
  assert.deepEqual(s.maybe.map((m) => m.cve).sort(), ['CVE-2024-0001', 'CVE-2024-0002']);
  assert.equal(s.not_affected, 0);
  assert.equal(s.update, null);
  assert.equal(s.near, null);
});

test('the results and the lists stand highest priority first', async () => {
  const table = parseScores(
    buildScores([
      { year: 2024, number: 30, priority: 0, cvss10: 90, cvssVersion: 31, epss100000: 500, percentile10000: 5000, flags: 1 },
      { year: 2024, number: 31, priority: 4, cvss10: 30, cvssVersion: 30, epss100000: 15000, percentile10000: 9000, flags: 0 },
      { year: 2024, number: 32, priority: 2, cvss10: 70, cvssVersion: 31, epss100000: 9000, percentile10000: 9000, flags: 0 },
      { year: 2024, number: 33, priority: 2, cvss10: 70, cvssVersion: 31, epss100000: 9000, percentile10000: 9000, flags: 0 },
      { year: 2024, number: 34, priority: 255, cvss10: 70, cvssVersion: 31, epss100000: NO_EPSS, percentile10000: NO_PERCENTILE, flags: 0 },
    ])
  );
  const products = new Map([
    [
      'test:rank',
      [
        row('CVE-2024-0030', { version: '1.0' }),
        row('CVE-2024-0031', { version: '1.0' }),
        row('CVE-2024-0032', { version: '1.0' }),
        row('CVE-2024-0033', { version: '1.0' }),
        row('CVE-2024-0034', { version: '1.0' }),
      ],
    ],
  ]);
  const { files } = await makeExport(products);
  const lookup = createLookup({ files, table });
  const answer = await lookup.lookup([{ ref: 's1', products: ['test:rank'], version: '1.0' }]);
  // rank: code ascending, then EPSS present before absent, then EPSS descending, then id ascending
  const wantOrder = ['CVE-2024-0030', 'CVE-2024-0032', 'CVE-2024-0033', 'CVE-2024-0031', 'CVE-2024-0034'];
  assert.deepEqual(answer.systems[0].affected.map((a) => a.cve), wantOrder);
  assert.deepEqual(answer.results.map((r) => r.cve), wantOrder);
  assert.equal(answer.results.length, 5);

  // other thresholds, another order: severe from 2.0, likely from 10%
  const other = await lookup.lookup([{ ref: 's1', products: ['test:rank'], version: '1.0' }], {
    thresholds: { cvss_threshold: 2.0, epss_threshold: 0.1 },
  });
  const otherOrder = ['CVE-2024-0030', 'CVE-2024-0031', 'CVE-2024-0032', 'CVE-2024-0033', 'CVE-2024-0034'];
  assert.deepEqual(other.systems[0].affected.map((a) => a.cve), otherOrder);
  assert.deepEqual(other.results.map((r) => r.priority), ['P1+', 'P1', 'P2', 'P2', 'Unscored']);
});

test('a rejected CVE is left out by the table flag as well as by a set', async () => {
  const table = parseScores(
    buildScores([
      { year: 2024, number: 7, priority: 1, cvss10: 80, cvssVersion: 31, epss100000: 50000, percentile10000: 5000, flags: 64 },
    ])
  );
  const products = new Map([['test:web', [row('CVE-2024-0007', { start: '1.0.0', start_incl: true, end: '2.0.0', end_incl: false })]]]);
  const { files } = await makeExport(products);
  const lookup = createLookup({ files, table });
  const answer = await lookup.lookup([{ ref: 's1', products: ['test:web'], version: '1.5' }]);
  const s = answer.systems[0];
  assert.deepEqual(s.affected, []);
  assert.deepEqual(s.maybe, []);
  assert.equal(s.not_affected, 0); // the rejected one is not counted at all
});

test('a product file is read once and kept, and dropped when the cap passes', async () => {
  // Two products in two different buckets (test:a in 3d, test:b in 5a), each
  // file bigger than a cap of ten bytes.
  assert.notEqual(bucketOf('test:a'), bucketOf('test:b'));
  const products = new Map([
    ['test:a', [row('CVE-2024-0001', { version: '1.0' })]],
    ['test:b', [row('CVE-2024-0002', { version: '1.0' })]],
  ]);
  const { files, server } = await makeExport(products);
  const bucketA = 'p/' + bucketOf('test:a') + '.';
  const bucketB = 'p/' + bucketOf('test:b') + '.';
  const getBucket = (prefix) => server.seen.filter((r) => r.url.includes('/' + prefix)).length;

  // A cap below one file: the least recently used file is dropped, so the
  // first product is read again after the second pushed it out.
  const lookup = createLookup({ files, maxCacheBytes: 10 });
  await lookup.lookup([{ ref: 's1', products: ['test:a'], version: '1.0' }]);
  await lookup.lookup([{ ref: 's2', products: ['test:b'], version: '1.0' }]);
  await lookup.lookup([{ ref: 's3', products: ['test:a'], version: '1.0' }]);
  assert.ok(getBucket(bucketA) >= 2, 'the dropped file is read again, saw ' + getBucket(bucketA));
  assert.equal(getBucket(bucketB), 1, 'the kept file is read once');

  // With a generous cap the same product is read once across two lookups.
  const products2 = new Map([['test:a', [row('CVE-2024-0001', { version: '1.0' })]]]);
  const exp2 = await makeExport(products2);
  const lookup2 = createLookup({ files: exp2.files });
  await lookup2.lookup([{ ref: 's1', products: ['test:a'], version: '1.0' }]);
  await lookup2.lookup([{ ref: 's2', products: ['test:a'], version: '1.0' }]);
  const bucketName = Object.keys(exp2.fileIndex).find((n) => n.startsWith('p/' + bucketOf('test:a') + '.'));
  const reads = exp2.server.seen.filter((r) => r.url.endsWith('/' + bucketName)).length;
  assert.equal(reads, 1, 'the kept product file is read once');
});

test('every request is a GET of a name from index.json', async () => {
  const products = new Map([
    ['test:a', [row('CVE-2024-0001', { version: '1.0' })]],
    ['test:b', [row('CVE-2024-0002', { version: '1.0' })]],
  ]);
  const { files, server, index } = await makeExport(products);
  const lookup = createLookup({ files });
  await lookup.lookup([
    { ref: 's1', products: ['test:a', 'test:b', 'test:a'], version: '1.0' },
    { ref: 's2', products: ['test:b'], version: '1.1' },
  ]);
  // Every request is a GET of index.json or of a name the index holds; the
  // names are hashes, so no address holds a product, a version or a count.
  for (const req of server.seen) {
    assert.equal(req.method, 'GET', 'a request that is not a GET: ' + req.url);
    const name = decodeURIComponent(new URL(req.url).pathname).replace(/^\/+/, '');
    const allowed = name === 'index.json' || Object.prototype.hasOwnProperty.call(index.files, name);
    assert.ok(allowed, 'a request outside the index: ' + name);
  }
  // The two products were asked for, so both bucket files were read.
  assert.ok(server.seen.some((r) => r.url.includes('/p/' + bucketOf('test:a') + '.')));
  assert.ok(server.seen.some((r) => r.url.includes('/p/' + bucketOf('test:b') + '.')));
});

test('the limits and the error codes', async () => {
  const products = new Map([
    ['test:web', [row('CVE-2024-0001', { version: '1.0' }), row('CVE-2024-0002', { version: '1.0' })]],
  ]);
  const { files } = await makeExport(products);

  const codeOf = async (fn) => {
    try {
      await fn();
      return null;
    } catch (err) {
      assert.ok(err instanceof LocalError, 'not a LocalError: ' + err);
      return err.code;
    }
  };

  // no reader
  assert.equal(await codeOf(() => createLookup({})), ERROR_CODES.VALIDATION);
  // a wrong bound
  assert.equal(await codeOf(() => createLookup({ files, maxSystems: 0 })), ERROR_CODES.VALIDATION);

  const lookup = createLookup({ files });
  // systems must be a list
  assert.equal(await codeOf(() => lookup.lookup('nope')), ERROR_CODES.VALIDATION);
  // more systems than the bound
  const many = [];
  for (let i = 0; i < 3; i++) many.push({ ref: 'r' + i, products: ['test:web'], version: '1.0' });
  const small = createLookup({ files, maxSystems: 2 });
  assert.equal(await codeOf(() => small.lookup(many)), ERROR_CODES.VALIDATION);
  // more products than the bound
  const wide = createLookup({ files, maxProducts: 1 });
  assert.equal(
    await codeOf(() => wide.lookup([{ ref: 'r', products: ['test:web', 'test:web'], version: '1.0' }])),
    ERROR_CODES.VALIDATION
  );
  // a system without its reference
  assert.equal(
    await codeOf(() => lookup.lookup([{ products: ['test:web'], version: '1.0' }])),
    ERROR_CODES.VALIDATION
  );
  // a system that names no products
  assert.equal(
    await codeOf(() => lookup.lookup([{ ref: 'r', version: '1.0' }])),
    ERROR_CODES.VALIDATION
  );
  // a product that is not text
  assert.equal(
    await codeOf(() => lookup.lookup([{ ref: 'r', products: [5], version: '1.0' }])),
    ERROR_CODES.VALIDATION
  );
  // more named CVEs than the bound
  const fewNames = createLookup({ files, maxNamedCves: 1 });
  assert.equal(
    await codeOf(() => fewNames.lookup([{ ref: 'r', products: ['test:web'], version: '1.0' }])),
    ERROR_CODES.TOO_MANY_CVES
  );
  // more judged rows than the bound
  const fewRows = createLookup({ files, maxJudgedRows: 1 });
  assert.equal(
    await codeOf(() => fewRows.lookup([{ ref: 'r', products: ['test:web'], version: '1.0' }])),
    ERROR_CODES.TOO_MANY_CVES
  );
  // wrong thresholds
  assert.equal(
    await codeOf(() => lookup.lookup([{ ref: 'r', products: ['test:web'], version: '1.0' }], { thresholds: { cvss_threshold: 'x', epss_threshold: 0.2 } })),
    ERROR_CODES.VALIDATION
  );
  // an aborted signal
  const controller = new AbortController();
  controller.abort();
  try {
    await lookup.lookup([{ ref: 'r', products: ['test:web'], version: '1.0' }], { signal: controller.signal });
    assert.fail('an aborted signal should throw');
  } catch (err) {
    assert.equal(err.name, 'AbortError');
  }
});

test('a cut or odd product file gives an error, never a wrong or empty list', async () => {
  const productsName = 'products.0000000000000000.txt';

  // A product the list names but the index holds no file for: not found.
  {
    const productsBytes = enc.encode('test:web\t1\n');
    const contents = new Map([[productsName, productsBytes]]);
    const fileIndex = {};
    fileIndex[productsName] = { bytes: productsBytes.length, sha256: await sha256Hex(productsBytes) };
    // no p/ file at all
    contents.set('index.json', buildIndex(fileIndex));
    const server = memoryServer(contents);
    const files = createDataFiles({ fetch: server.fetch, baseUrl: BASE });
    const lookup = createLookup({ files });
    await assert.rejects(
      () => lookup.lookup([{ ref: 'r', products: ['test:web'], version: '1.0' }]),
      (err) => err instanceof LocalError && err.code === ERROR_CODES.NOT_FOUND
    );
  }
  // A bucket file that is valid JSON but the wrong shape.
  {
    const wrongBytes = enc.encode(JSON.stringify(['not', 'an', 'object']));
    const productsBytes = enc.encode('test:web\t1\n');
    const contents = new Map([[productsName, productsBytes]]);
    const fileIndex = {};
    fileIndex[productsName] = { bytes: productsBytes.length, sha256: await sha256Hex(productsBytes) };
    const pName = 'p/' + bucketOf('test:web') + '.0000000000000000.json';
    contents.set(pName, wrongBytes);
    fileIndex[pName] = { bytes: wrongBytes.length, sha256: await sha256Hex(wrongBytes) };
    contents.set('index.json', buildIndex(fileIndex));
    const server = memoryServer(contents);
    const files = createDataFiles({ fetch: server.fetch, baseUrl: BASE });
    const lookup = createLookup({ files });
    await assert.rejects(
      () => lookup.lookup([{ ref: 'r', products: ['test:web'], version: '1.0' }]),
      (err) => err instanceof LocalError && err.code === ERROR_CODES.VALIDATION
    );
  }
  // A bucket file that holds neither the product it should.
  {
    const otherBytes = enc.encode(JSON.stringify({ 'test:other': [row('CVE-2024-0001', { version: '1.0' })] }));
    const productsBytes = enc.encode('test:web\t1\n');
    const contents = new Map([[productsName, productsBytes]]);
    const fileIndex = {};
    fileIndex[productsName] = { bytes: productsBytes.length, sha256: await sha256Hex(productsBytes) };
    const pName = 'p/' + bucketOf('test:web') + '.0000000000000000.json';
    contents.set(pName, otherBytes);
    fileIndex[pName] = { bytes: otherBytes.length, sha256: await sha256Hex(otherBytes) };
    contents.set('index.json', buildIndex(fileIndex));
    const server = memoryServer(contents);
    const files = createDataFiles({ fetch: server.fetch, baseUrl: BASE });
    const lookup = createLookup({ files });
    await assert.rejects(
      () => lookup.lookup([{ ref: 'r', products: ['test:web'], version: '1.0' }]),
      (err) => err instanceof LocalError && err.code === ERROR_CODES.VALIDATION
    );
  }
  // A row without a CVE id.
  {
    const badRow = { version: '1.0', version_update: '', start: '', start_incl: false, end: '', end_incl: false, platform: false };
    const badBytes = enc.encode(JSON.stringify({ 'test:web': [badRow] }));
    const productsBytes = enc.encode('test:web\t1\n');
    const contents = new Map([[productsName, productsBytes]]);
    const fileIndex = {};
    fileIndex[productsName] = { bytes: productsBytes.length, sha256: await sha256Hex(productsBytes) };
    const pName = 'p/' + bucketOf('test:web') + '.0000000000000000.json';
    contents.set(pName, badBytes);
    fileIndex[pName] = { bytes: badBytes.length, sha256: await sha256Hex(badBytes) };
    contents.set('index.json', buildIndex(fileIndex));
    const server = memoryServer(contents);
    const files = createDataFiles({ fetch: server.fetch, baseUrl: BASE });
    const lookup = createLookup({ files });
    await assert.rejects(
      () => lookup.lookup([{ ref: 'r', products: ['test:web'], version: '1.0' }]),
      (err) => err instanceof LocalError && err.code === ERROR_CODES.VALIDATION
    );
  }
  // A cut file: the bytes do not match the size and checksum the index names.
  // memoryServer copies its Map, so the cut goes through its put, not the Map.
  {
    const products = new Map([['test:web', [row('CVE-2024-0001', { version: '1.0' })]]]);
    const { server, contents, fileIndex } = await makeExport(products);
    const pName = Object.keys(fileIndex).find((n) => n.startsWith('p/'));
    const whole = contents.get(pName);
    server.put(pName, whole.slice(0, Math.floor(whole.length / 2))); // cut in half
    const files = createDataFiles({ fetch: server.fetch, baseUrl: BASE });
    const lookup = createLookup({ files });
    await assert.rejects(
      () => lookup.lookup([{ ref: 'r', products: ['test:web'], version: '1.0' }]),
      (err) => err instanceof LocalError && err.code === ERROR_CODES.VALIDATION
    );
  }
});

// The joined products: the widening, the capped `see`, the group
// names that are never unknown, and the malformed file. The widen cases of
// cases.json run over the fixture; the answers run over hand-made sets.

test('every widen case of cases.json agrees', () => {
  const joined = parseJoined({ joined: { joined: joinedFixture.groups } });
  assert.equal(joinedFixture.joined.widen.length, 6);
  for (const cs of joinedFixture.joined.widen) {
    const got = widenProducts(cs.products, joined.sameOf, joined.members, joined.seeOf);
    assert.deepEqual(got.normal, cs.normal, JSON.stringify(cs));
    assert.deepEqual(got.see, cs.see, JSON.stringify(cs));
  }
});

test('a same group widens the products of a system, both ways', async () => {
  const products = new Map([
    ['test:one', [row('CVE-2024-0001', { version: '1.5' })]],
    ['test:two', [row('CVE-2024-0002', { version: '1.5' })]],
  ]);
  const environment = {
    products: [],
    joined: { version: 1, joined: [{ id: 'test:one', same: ['test:two'], cves: 2 }] },
  };
  const { files } = await makeExport(products);
  const lookup = createLookup({ files, environment });
  // asking one name reads the rows of the whole group
  const one = await lookup.lookup([{ ref: 's1', products: ['test:one'], version: '1.5' }]);
  assert.deepEqual(one.systems[0].affected.map((a) => a.cve).sort(), ['CVE-2024-0001', 'CVE-2024-0002']);
  assert.deepEqual(one.systems[0].unknown_products, []);
  // and the other way round: a member widens to the group
  const two = await lookup.lookup([{ ref: 's2', products: ['test:two'], version: '1.5' }]);
  assert.deepEqual(two.systems[0].affected.map((a) => a.cve).sort(), ['CVE-2024-0001', 'CVE-2024-0002']);
});

test('a name of a group without rows is skipped, not an unknown product', async () => {
  const products = new Map([['test:one', [row('CVE-2024-0001', { version: '1.5' })]]]);
  const environment = {
    products: [],
    joined: { version: 1, joined: [{ id: 'test:one', same: ['test:two'], cves: 1 }] },
  };
  // test:two has no rows in the set, but the group knows the name
  const { files } = await makeExport(products);
  const lookup = createLookup({ files, environment });
  const answer = await lookup.lookup([{ ref: 's1', products: ['test:one', 'test:two', 'test:nope'], version: '1.5' }]);
  const s = answer.systems[0];
  assert.deepEqual(s.unknown_products, ['test:nope']); // the group knows test:two, not test:nope
  assert.deepEqual(s.affected.map((a) => a.cve), ['CVE-2024-0001']);
});

test('a see target caps at a maybe, and a repair in the version line counts nothing', async () => {
  const products = new Map([
    ['test:normal', [row('CVE-2024-0001', { version: '1.5' })]],
    ['test:see', [row('CVE-2024-0002', { version: '1.5' })]],
    ['test:see2', [row('CVE-2024-0003', { start: '1.0', start_incl: true, end: '1.5', end_incl: false })]],
  ]);
  const environment = {
    products: [],
    joined: { version: 1, joined: [{ id: 'test:ask', see: ['test:see', 'test:see2'], cves: 2 }] },
  };
  const { files } = await makeExport(products);
  const lookup = createLookup({ files, environment });
  // test:ask is a see id with no rows of its own: the only answer is the
  // capped see CVE; the one repaired in the version's own line counts nothing
  const answer = await lookup.lookup([{ ref: 's1', products: ['test:ask'], version: '1.5' }]);
  const s = answer.systems[0];
  assert.deepEqual(s.unknown_products, []); // the group knows the see id
  assert.deepEqual(s.affected, []);
  assert.deepEqual(s.maybe, [{ cve: 'CVE-2024-0002', why: 'version', fixed_in: null }]);
  assert.equal(s.not_affected, 0);
  assert.equal(s.update, null);
  assert.equal(s.near, null);
  // a CVE the normal products name keeps the normal verdict, a "no" included
  const both = await lookup.lookup([{ ref: 's2', products: ['test:normal', 'test:ask'], version: '1.5' }]);
  const b = both.systems[0];
  assert.deepEqual(b.affected.map((a) => a.cve), ['CVE-2024-0001']);
  assert.deepEqual(b.maybe, [{ cve: 'CVE-2024-0002', why: 'version', fixed_in: null }]);
});

// The precise-versions exception counts per product name: the exact versions
// of a CVE are gathered per product (names of one joined group share one
// set), so the 7.6 of a long-support edition says nothing about the main
// product. The sets are the hand-made ones above.

const RHEL = ['redhat:enterprise_linux_server', 'redhat:enterprise_linux_server_aus'];

test('the precise exception reads the exact versions of one product only', async () => {
  const products = new Map([
    ['redhat:enterprise_linux_server', [row('CVE-2024-0101', { version: '7' })]],
    ['redhat:enterprise_linux_server_aus', [row('CVE-2024-0101', { version: '7.6' })]],
  ]);
  const { files } = await makeExport(products);
  const lookup = createLookup({ files });
  const answer = await lookup.lookup([
    { ref: 'a', products: RHEL, version: '7.9' },
    { ref: 'b', products: RHEL, version: '7.6' },
    { ref: 'c', products: RHEL, version: '7' },
    { ref: 'd', products: RHEL, version: '8.1' },
  ]);
  const [s79, s76, s7, s81] = answer.systems;
  // 7.9 is checked by hand: the 7.6 of the edition says nothing about the 7
  // of the main product
  assert.deepEqual(s79.affected, []);
  assert.deepEqual(s79.maybe, [{ cve: 'CVE-2024-0101', why: 'version', fixed_in: null }]);
  // 7.6 and 7 are affected: each name holds its own exact version
  assert.deepEqual(s76.affected.map((a) => a.cve), ['CVE-2024-0101']);
  assert.deepEqual(s7.affected.map((a) => a.cve), ['CVE-2024-0101']);
  // 8.1 is named by neither
  assert.deepEqual(s81.affected, []);
  assert.deepEqual(s81.maybe, []);
  assert.equal(s81.not_affected, 1);
});

test('two exact versions on one name still clear the beginning', async () => {
  const products = new Map([
    [
      'redhat:enterprise_linux_server',
      [row('CVE-2024-0102', { version: '7' }), row('CVE-2024-0102', { version: '7.6' })],
    ],
  ]);
  const { files } = await makeExport(products);
  const lookup = createLookup({ files });
  const answer = await lookup.lookup([{ ref: 'a', products: ['redhat:enterprise_linux_server'], version: '7.9' }]);
  const s = answer.systems[0];
  // The CVE lists the more precise 7.6 in the same line: 7.9 is not named
  assert.deepEqual(s.affected, []);
  assert.deepEqual(s.maybe, []);
  assert.equal(s.not_affected, 1);
});

test('two names of one joined group share one set', async () => {
  const products = new Map([
    ['redhat:enterprise_linux_server', [row('CVE-2024-0103', { version: '7' })]],
    ['redhat:enterprise_linux_server_aus', [row('CVE-2024-0103', { version: '7.6' })]],
  ]);
  const environment = {
    products: [],
    joined: { version: 1, joined: [{ id: 'redhat:enterprise_linux', same: RHEL, cves: 1 }] },
  };
  const { files } = await makeExport(products);
  const lookup = createLookup({ files, environment });
  const answer = await lookup.lookup([{ ref: 'a', products: ['redhat:enterprise_linux'], version: '7.9' }]);
  const s = answer.systems[0];
  // The group calls the two names the very same product: the 7.6 clears the 7
  assert.deepEqual(s.affected, []);
  assert.deepEqual(s.maybe, []);
  assert.equal(s.not_affected, 1);
});

test('the update advice of the first case names no version free of a CVE the lookup calls check by hand', async () => {
  // The first case with a range on the main product, so the advice has a
  // candidate to judge: 5.0 up to 7.9, the exact 7 of the main product and
  // the exact 7.6 of the edition.
  const products = new Map([
    [
      'redhat:enterprise_linux_server',
      [
        row('CVE-2024-0104', { version: '7' }),
        row('CVE-2024-0104', { start: '5.0', start_incl: true, end: '7.9', end_incl: false }),
      ],
    ],
    ['redhat:enterprise_linux_server_aus', [row('CVE-2024-0104', { version: '7.6' })]],
  ]);
  const { files } = await makeExport(products);
  const lookup = createLookup({ files });
  const answer = await lookup.lookup([
    { ref: 'a', products: RHEL, version: '7' },
    { ref: 'b', products: RHEL, version: '7.9' },
  ]);
  const [at7, at79] = answer.systems;
  // At 7 the CVE is affected; at 7.9 it is checked by hand
  assert.deepEqual(at7.affected.map((a) => a.cve), ['CVE-2024-0104']);
  assert.deepEqual(at79.maybe, [{ cve: 'CVE-2024-0104', why: 'version', fixed_in: null }]);
  // The advice at 7 names no version as free of the CVE: its only candidate,
  // 7.9, is checked by hand there, so it repairs nothing. The sets gathered
  // per product keep the 7.6 of the edition out of the judgment of the 7 of
  // the main product; under one set per CVE the edition would have cleared it
  // and the advice would have named 7.9.
  assert.equal(at7.update, null);
  assert.equal(at7.near, null);
});

test('a malformed joined file is an error with a sentence', async () => {
  const products = new Map([['test:web', [row('CVE-2024-0001', { version: '1.5' })]]]);
  const { files } = await makeExport(products);
  const wrong = [
    [{ products: [], joined: 3 }, 'joined not an object'],
    [{ products: [], joined: { version: 1 } }, 'joined without its list'],
    [{ products: [], joined: { joined: 'no' } }, 'the list is not a list'],
    [{ products: [], joined: { joined: [null] } }, 'a group that is not a group'],
    [{ products: [], joined: { joined: [{ id: 'a:b' }, { id: 'a:b' }] } }, 'an id used twice'],
    [{ products: [], joined: { joined: [{ id: '', same: ['a:b'] }] } }, 'a group without its id'],
    [{ products: [], joined: { joined: [{ id: 'a:b', same: ['a:b'] }] } }, 'a group that names itself'],
    [{ products: [], joined: { joined: [{ id: 'a:b', see: ['a:b'] }] } }, 'a see that points at itself'],
    [
      { products: [], joined: { joined: [{ id: 'a:b', same: ['a:b', 'c:d'] }, { id: 'e:f', same: ['c:d'] }] } },
      'a name in two same groups',
    ],
    [{ products: [], joined: { joined: [{ id: 'a:b', same: 'no' }] } }, 'a same list that is not a list'],
    [{ products: [], joined: { joined: [{ id: 'a:b', see: [''] }] } }, 'a see name that is not text'],
    [{ products: [], joined: { joined: [{ id: 'a:b', cves: 'many' }] } }, 'a cves count that is not a number'],
  ];
  for (const [environment, what] of wrong) {
    assert.throws(
      () => createLookup({ files, environment }),
      (err) => err instanceof LocalError && err.code === ERROR_CODES.VALIDATION,
      'refused: ' + what
    );
  }
  // a set without the joined key is read as today
  const plain = createLookup({ files, environment: { products: [] } });
  const answer = await plain.lookup([{ ref: 's1', products: ['test:web'], version: '1.5' }]);
  assert.deepEqual(answer.systems[0].affected.map((a) => a.cve), ['CVE-2024-0001']);
});

test('own and own_urgent count the CVEs of the products at the advised version', async () => {
  const table = parseScores(
    buildScores([
      // CVE-2024-0010 is P4 at the defaults; CVE-2024-0011 is P1.
      { year: 2024, number: 10, priority: 4, cvss10: 30, cvssVersion: 31, epss100000: 1000, percentile10000: 1000, flags: 0 },
      { year: 2024, number: 11, priority: 1, cvss10: 90, cvssVersion: 31, epss100000: 50000, percentile10000: 5000, flags: 0 },
    ])
  );
  const products = new Map([
    [
      'test:own',
      [
        row('CVE-2024-0010', { start: '1.0', start_incl: true, end: '2.0', end_incl: false }),
        row('CVE-2024-0011', { start: '1.0', start_incl: true }), // no end: always affected
      ],
    ],
  ]);
  const { files } = await makeExport(products);
  // With the table: the update 2.0 leaves CVE-2024-0011 affected, and it is
  // P1 at the defaults, so own is 1 and own_urgent is 1.
  const lookup = createLookup({ files, table });
  const answer = await lookup.lookup([{ ref: 's1', products: ['test:own'], version: '1.5' }]);
  const s = answer.systems[0];
  assert.equal(fmtU(s.update), '2.0/F/1/0/2');
  assert.equal(s.update.own, 1);
  assert.equal(s.update.own_urgent, 1);
  // Other thresholds make the P1 a P4: own_urgent follows the request.
  const other = await lookup.lookup([{ ref: 's1', products: ['test:own'], version: '1.5' }], {
    thresholds: { cvss_threshold: 9.5, epss_threshold: 0.6 },
  });
  assert.equal(other.systems[0].update.own, 1);
  assert.equal(other.systems[0].update.own_urgent, 0);
  // Without the table there is no scorer: own_urgent is null, own still counts.
  const bare = createLookup({ files });
  const plain = await bare.lookup([{ ref: 's1', products: ['test:own'], version: '1.5' }]);
  assert.equal(plain.systems[0].update.own, 1);
  assert.equal(plain.systems[0].update.own_urgent, null);
});

test('the update walk moves the answer to the newest version of its line', async () => {
  // A: repaired by 2.0. D: not affected at 1.5 (it starts at 2.0) but affected
  // at 2.0, and its end 2.5 is in the same line: the walk moves the answer
  // there, and the guard still repairs A.
  const products = new Map([
    [
      'test:walk',
      [
        row('CVE-2024-0020', { start: '1.0', start_incl: true, end: '2.0', end_incl: false }),
        row('CVE-2024-0021', { start: '2.0', start_incl: true, end: '2.5', end_incl: false }),
      ],
    ],
  ]);
  const { files } = await makeExport(products);
  const lookup = createLookup({ files });
  const answer = await lookup.lookup([{ ref: 's1', products: ['test:walk'], version: '1.5' }]);
  const s = answer.systems[0];
  // The search finds 2.0 (it repairs A); the walk finds D affected at 2.0 and
  // moves to 2.5, which still repairs A and leaves nothing affected.
  assert.equal(fmtU(s.update), '2.5/F/1/0/1');
  assert.equal(s.update.own, 0); // nothing of the products is affected at 2.5
  assert.deepEqual(s.affected.map((a) => a.cve), ['CVE-2024-0020']);
  assert.deepEqual(s.affected[0].repaired_by, { update: true, near: false });
});
// A model number is not a version: the lookup judges a version that reads as a
// model of the box (not a version the data knows) as unknown, every row a maybe,
// unless the version fits a declared form. Over a small made-up set, as the
// other tests of this file do it.

// A firewall whose rows are 7.x and 8.x: the biggest first number (known) is 8,
// so a model-shaped version above it (60f) is a model and 7.2.5 is a version.
const FW = new Map([
  [
    'test:fw',
    [
      row('CVE-2024-0001', { start: '6.4.0', start_incl: true, end: '7.0.18', end_incl: false }),
      row('CVE-2024-0002', { start: '7.2.0', start_incl: true, end: '7.2.12', end_incl: false }),
      row('CVE-2024-0003', { version: '7.4.1' }),
    ],
  ],
]);

test('a model number makes every CVE a maybe, unknown, with no update', async () => {
  const { files } = await makeExport(FW);
  const lookup = createLookup({ files });
  // 60f against the known 8: more than twice (16) and at least 20 above (52)
  const s = (await lookup.lookup([{ ref: 's1', products: ['test:fw'], version: '60f' }])).systems[0];
  assert.equal(s.version_form, 'unknown');
  assert.equal(s.version_example, null);
  assert.equal(s.version_where, null);
  assert.equal(s.version_used, null);
  assert.deepEqual(s.affected, []);
  assert.equal(s.not_affected, 0);
  assert.deepEqual(
    s.maybe.map((m) => m.cve).sort(),
    ['CVE-2024-0001', 'CVE-2024-0002', 'CVE-2024-0003']
  );
  assert.ok(s.maybe.every((m) => m.why === 'version' && m.fixed_in === null));
  assert.equal(s.update, null);
  assert.equal(s.near, null);
});

test('a version is still a version beside a model number', async () => {
  const { files } = await makeExport(FW);
  const lookup = createLookup({ files });
  // 7.2.5 is a version: inside the 7.2.0-7.2.12 range, above the other two
  const s = (await lookup.lookup([{ ref: 's1', products: ['test:fw'], version: '7.2.5' }])).systems[0];
  assert.equal(s.version_form, 'ok');
  assert.deepEqual(s.affected.map((a) => a.cve), ['CVE-2024-0002']);
  assert.equal(s.not_affected, 2);
  assert.deepEqual(s.maybe, []);
});

test('a product with year versions keeps a year a version and a big number a model', async () => {
  const products = new Map([
    [
      'test:year',
      [row('CVE-2024-0010', { version: '2019' }), row('CVE-2024-0011', { version: '2016' })],
    ],
  ]);
  const { files } = await makeExport(products);
  const lookup = createLookup({ files });
  // the known is 2019; "2023" is a year and no model, so it is judged as a
  // version: above both exact years, a no
  const year = (await lookup.lookup([{ ref: 's1', products: ['test:year'], version: '2023' }])).systems[0];
  assert.equal(year.version_form, 'ok');
  assert.deepEqual(year.affected, []);
  assert.equal(year.not_affected, 2);
  // "5000" is more than twice 2019 and at least 20 above: a model
  const model = (await lookup.lookup([{ ref: 's2', products: ['test:year'], version: '5000' }])).systems[0];
  assert.equal(model.version_form, 'unknown');
  assert.deepEqual(model.affected, []);
  assert.equal(model.not_affected, 0);
  assert.deepEqual(
    model.maybe.map((m) => m.cve).sort(),
    ['CVE-2024-0010', 'CVE-2024-0011']
  );
});

test('a declared version form that fits turns the model rule off', async () => {
  const environment = {
    products: [{ cpe: ['test:fw'], versions: { starts: ['60'], example: '60x', where: 'the model line' } }],
  };
  const { files } = await makeExport(FW);
  const lookup = createLookup({ files, environment });
  // the known is 8, so 60f would be a model, but it fits the declared form
  // (starts with "60"), so the rule is off and it is judged as the version it
  // is: above the 7.x range and the exact 7.4.1, a no for all
  const s = (await lookup.lookup([{ ref: 's1', products: ['test:fw'], version: '60F' }])).systems[0];
  assert.equal(s.version_form, 'ok');
  assert.deepEqual(s.maybe, []);
  assert.equal(s.not_affected, 3);
});

test('a joined group whose other name holds the bigger number keeps the version a version', async () => {
  const environment = {
    products: [],
    joined: { version: 1, joined: [{ id: 'test:grp', same: ['test:a', 'test:b'], cves: 2 }] },
  };
  const products = new Map([
    ['test:a', [row('CVE-2024-0050', { start: '7.0', start_incl: true, end: '8.0', end_incl: false })]],
    ['test:b', [row('CVE-2024-0051', { version: '100.0' })]],
  ]);
  const { files } = await makeExport(products);
  const lookup = createLookup({ files, environment });
  // asking test:a widens to the group; the known is the biggest first number
  // over both, 100, so 60F is no model (60 is not more than 200) and is judged
  // as a version: above the 7.0-8.0 range and the exact 100.0, a no for both
  const s = (await lookup.lookup([{ ref: 's1', products: ['test:a'], version: '60F' }])).systems[0];
  assert.equal(s.version_form, 'ok');
  assert.deepEqual(s.maybe, []);
  assert.equal(s.not_affected, 2);
});

test('a see product of a model version is capped as today', async () => {
  const environment = {
    products: [],
    joined: { version: 1, joined: [{ id: 'test:ask', see: ['test:see'], cves: 1 }] },
  };
  const products = new Map([
    ['test:normal', [row('CVE-2024-0060', { start: '7.0', start_incl: true, end: '8.0', end_incl: false })]],
    ['test:see', [row('CVE-2024-0061', { start: '7.0', start_incl: true, end: '8.0', end_incl: false })]],
  ]);
  const { files } = await makeExport(products);
  const lookup = createLookup({ files, environment });
  // 60F is a model (the known is 8 from the normal product); the normal CVE and
  // the see CVE are both maybes with reason version, and the see is capped
  const s = (await lookup.lookup([{ ref: 's1', products: ['test:normal', 'test:ask'], version: '60F' }])).systems[0];
  assert.equal(s.version_form, 'unknown');
  assert.deepEqual(s.affected, []);
  assert.deepEqual(
    s.maybe.map((m) => m.cve).sort(),
    ['CVE-2024-0060', 'CVE-2024-0061']
  );
  assert.ok(s.maybe.every((m) => m.why === 'version'));
  assert.equal(s.update, null);
  assert.equal(s.near, null);
});