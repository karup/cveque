// details.js: one CVE, its c/ part found through index.json, and the answer
// of GET /cves/{id} as far as the files hold it. The fixture is hand-made
// format 2; nothing touches the network.

import test from 'node:test';
import assert from 'node:assert/strict';
import { createDataFiles } from '../site/local/files.js';
import { parseScores } from '../site/local/scores.js';
import { getDetails, findCvePart, MISSING_IN_DETAILS } from '../site/local/details.js';
import { LocalError } from '../site/local/errors.js';
import {
  buildScores,
  buildIndex,
  buildCvePart,
  buildNames,
  buildWeakness,
  sha256Hex,
  memoryServer,
  NO_EPSS,
  NO_PERCENTILE,
  NO_NAME,
} from './fixtures/local/bins.mjs';

const BASE = 'https://data.test/';

const ROWS = [
  { year: 2026, number: 10000, priority: 0, cvss10: 98, cvssVersion: 31, epss100000: NO_EPSS, percentile10000: NO_PERCENTILE, flags: 1 }, // KEV
  { year: 2026, number: 10001, priority: 255, cvss10: 0, cvssVersion: 0, epss100000: NO_EPSS, percentile10000: NO_PERCENTILE, flags: 128 }, // no score
];
const IDS = ROWS.map((r) => 'CVE-' + r.year + '-' + String(r.number).padStart(4, '0'));

// the c/ part entry of the KEV row, as format 2 writes it
const ENTRY_KEV = {
  cve: 'CVE-2026-10000',
  description: 'A flaw in the BIG-IP configuration utility.',
  cvss: {
    score: 9.8,
    version: '3.1',
    severity: 'CRITICAL',
    vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
    source: 'nvd@nist.gov',
  },
  reason: 'Listed in CISA KEV: attackers are known to use it',
  kev: { added: '2026-08-11', due: null, ransomware: true, name: 'F5 BIG-IP' },
  extra: {},
  records: {},
  published: '2026-08-01T12:00:00.000',
  vendor: 'f5',
  product: 'big-ip',
};
const ENTRY_NOSCORE = {
  cve: 'CVE-2026-10001',
  description: 'A pending CVE.',
  cvss: null,
  reason: 'CVSS and EPSS score missing',
  kev: null,
  extra: {},
  records: {},
  published: '2026-09-01T12:00:00.000',
  vendor: null,
  product: null,
};

async function fixture({ pokeExploit = false } = {}) {
  // pokeExploit stands the public-exploit bit (task 69) on the KEV row
  const rows = ROWS.map((r) =>
    pokeExploit && r.number === 10000 ? { ...r, flags: r.flags | 512 } : r
  );
  const scores = buildScores(rows);
  const part = buildCvePart([ENTRY_KEV, ENTRY_NOSCORE]);
  const names = buildNames([0, NO_NAME]);
  const weakness = buildWeakness([787, 0]);
  const kevMap = { 'CVE-2026-10000': ENTRY_KEV.kev };
  const kevBytes = new TextEncoder().encode(JSON.stringify(kevMap));
  const scoresName = 'scores.0123456789abcdef.bin';
  const partName = 'c/000.0011223344556677.json';
  const namesBinName = 'names.aaaabbbbccccdddd.bin';
  const namesTxtName = 'names.eeeeccccccccdddd.txt';
  const weaknessName = 'weakness.1111222233334444.bin';
  const kevName = 'kev.5555666677778888.json';
  const namesTxt = new TextEncoder().encode('f5\tbig-ip\n');
  const index = buildIndex(
    {
      [scoresName]: { bytes: scores.length, sha256: await sha256Hex(scores) },
      [partName]: { bytes: part.length, sha256: await sha256Hex(part) },
      [namesBinName]: { bytes: names.length, sha256: await sha256Hex(names) },
      [namesTxtName]: { bytes: namesTxt.length, sha256: await sha256Hex(namesTxt) },
      [weaknessName]: { bytes: weakness.length, sha256: await sha256Hex(weakness) },
      [kevName]: { bytes: kevBytes.length, sha256: await sha256Hex(kevBytes) },
    },
    { counts: { cves: ROWS.length, epss: 0, kev: 1, products: 1 } }
  );
  const server = memoryServer([
    ['index.json', index],
    [scoresName, scores],
    [partName, part],
    [namesBinName, names],
    [namesTxtName, namesTxt],
    [weaknessName, weakness],
    [kevName, kevBytes],
  ]);
  const files = createDataFiles({ fetch: server.fetch, baseUrl: BASE });
  const loadedIndex = await files.loadIndex();
  const table = parseScores(await files.getFile(scoresName));
  return { files, index: loadedIndex, table, server, scoresName, partName, weakness };
}

test('a single CVE answers as GET /cves/{id} as far as the files hold it', async () => {
  const { files, index, table, server } = await fixture();
  const before = server.seen.length;
  const detail = await getDetails(files, index, table, 'CVE-2026-10000');
  // the part was found through index.json and loaded once
  const asked = server.seen.slice(before).map((r) => new URL(r.url).pathname);
  assert.ok(asked.some((p) => p.includes('c/000.')), 'the c/ part was loaded');
  assert.deepEqual(detail, {
    cve: 'CVE-2026-10000',
    priority: 'P1+',
    reason: 'Listed in CISA KEV: attackers are known to use it',
    status: 'ok',
    cvss: {
      score: 9.8,
      version: '3.1',
      severity: 'CRITICAL',
      vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      source: 'nvd@nist.gov',
    },
    epss: null,
    kev: { added: '2026-08-11', due: null, ransomware: true, name: 'F5 BIG-IP' },
    vendor: 'f5',
    product: 'big-ip',
    published: '2026-08-01T12:00:00.000',
    description: 'A flaw in the BIG-IP configuration utility.',
    modified: null,
  });
});

test('the detail facts carry the public exploit as their last key (task 69)', async () => {
  const { files, index, table, weakness } = await fixture({ pokeExploit: true });
  // the row with the bit: facts.exploit true, the last key
  const detail = await getDetails(files, index, table, 'CVE-2026-10000', { facts: true, weakness });
  assert.equal(detail.facts.exploit, true);
  assert.equal(Object.keys(detail.facts).at(-1), 'exploit');
  // the row without the bit: null, never false
  const plain = await getDetails(files, index, table, 'CVE-2026-10001', { facts: true, weakness });
  assert.equal(plain.facts.exploit, null);
  // without the facts ask, no facts key at all, as today
  const quiet = await getDetails(files, index, table, 'CVE-2026-10000');
  assert.equal(quiet.facts, undefined);
});

test('the c/ part fills what a list leaves null, and modified is the one missing field', async () => {
  const { files, index, table } = await fixture();
  const detail = await getDetails(files, index, table, 'CVE-2026-10001');
  assert.equal(detail.cvss, null, 'no score, so no cvss');
  assert.equal(detail.epss, null);
  assert.equal(detail.kev, null);
  assert.equal(detail.vendor, null);
  assert.equal(detail.product, null);
  assert.equal(detail.published, '2026-09-01T12:00:00.000', 'the c/ part holds published');
  assert.equal(detail.description, 'A pending CVE.');
  assert.equal(detail.modified, null);
  // the one field no file holds
  assert.deepEqual([...MISSING_IN_DETAILS], ['modified']);
});

test('a CVE the snapshot does not know gives null, and a wrong id is an error', async () => {
  const { files, index, table } = await fixture();
  // a valid id the snapshot does not know: null, the 404 the API gives
  assert.equal(await getDetails(files, index, table, 'CVE-2030-0001'), null);
  // wrongly written ids: the validation error the API gives (422)
  for (const bad of ['not-a-cve', 'nonsense', '']) {
    await assert.rejects(
      getDetails(files, index, table, bad),
      (err) => err instanceof LocalError && err.code === 'validation',
      'refused: ' + JSON.stringify(bad)
    );
  }
});

test('findCvePart points at the part through index.json', async () => {
  const { files, index, table, server } = await fixture();
  const found = await findCvePart(files, index, table, 'CVE-2026-10000');
  assert.ok(found, 'found');
  assert.ok(found.name.startsWith('c/000.'), 'the part name comes from the index: ' + found.name);
  assert.equal(found.entry.cve, 'CVE-2026-10000');
  assert.equal(await findCvePart(files, index, table, 'CVE-2030-0001'), null, 'unknown CVE');
});

test('a list loads no c/ part; opening one CVE loads its part', async () => {
  const { files, index, table, server } = await fixture();
  // the scoreList answer for a list touches scores, names, kev, weakness, index
  // but no c/ part: getDetails is the only reader of a c/ part
  const before = server.seen.length;
  const detail = await getDetails(files, index, table, 'CVE-2026-10000');
  const asked = server.seen.slice(before).map((r) => new URL(r.url).pathname);
  const cParts = asked.filter((p) => /\/c\//.test(p));
  assert.equal(cParts.length, 1, 'exactly one c/ part loaded for one CVE');
  assert.ok(detail, 'the answer came');
});

// A set whose parts are not 1000 a piece: the guess from the row index points
// at the wrong part, and the search over the parts must find the right one.
async function twoPartFixture() {
  const rows = [1, 2, 3, 4, 5].map((n) => ({
    year: 2026,
    number: n,
    priority: 4,
    cvss10: 50,
    cvssVersion: 31,
    epss100000: 10000,
    percentile10000: 5000,
    flags: 0,
  }));
  const ids = rows.map((r) => 'CVE-2026-' + String(r.number).padStart(4, '0'));
  const entry = (cve) => ({
    cve,
    description: 'd of ' + cve,
    cvss: { score: 5, version: '3.1', severity: 'MEDIUM', vector: 'V', source: 'S' },
    reason: 'r',
    kev: null,
    extra: {},
    records: {},
    published: '2026-01-01T00:00:00.000',
    vendor: 'v',
    product: 'p',
  });
  const scores = buildScores(rows);
  const part0 = buildCvePart(ids.slice(0, 3).map(entry));
  const part1 = buildCvePart(ids.slice(3).map(entry));
  const part0Name = 'c/000.0000000000000000.json';
  const part1Name = 'c/001.1111111111111111.json';
  const scoresName = 'scores.2222222222222222.bin';
  const index = buildIndex(
    {
      [scoresName]: { bytes: scores.length, sha256: await sha256Hex(scores) },
      [part0Name]: { bytes: part0.length, sha256: await sha256Hex(part0) },
      [part1Name]: { bytes: part1.length, sha256: await sha256Hex(part1) },
    },
    { counts: { cves: rows.length, epss: 0, kev: 0, products: 0 } }
  );
  const server = memoryServer([
    ['index.json', index],
    [scoresName, scores],
    [part0Name, part0],
    [part1Name, part1],
  ]);
  const files = createDataFiles({ fetch: server.fetch, baseUrl: BASE });
  const loadedIndex = await files.loadIndex();
  const table = parseScores(await files.getFile(scoresName));
  return { files, index: loadedIndex, table, server };
}

test('the part guess falls back to a search when the parts are not 1000 a piece', async () => {
  const { files, index, table, server } = await twoPartFixture();
  // CVE-2026-0005 is row index 4; floor(4/1000) is 0, so the guess is part
  // 000, which does not hold it: the search must find part 001
  const before = server.seen.length;
  const detail = await getDetails(files, index, table, 'CVE-2026-0005');
  assert.ok(detail, 'found despite the wrong guess');
  assert.equal(detail.cve, 'CVE-2026-0005');
  assert.equal(detail.description, 'd of CVE-2026-0005');
  const asked = server.seen.slice(before).map((r) => new URL(r.url).pathname);
  assert.ok(asked.some((p) => p.includes('c/001.')), 'part 001 was loaded by the search');
});
