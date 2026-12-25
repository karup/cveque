// The real export, read through the real reader: every file's checksum, the
// whole scores table against the priority rules, the cases of the full
// cases.json, and the measurements the task asks for (rank 10,000 CVEs under
// a second after loading, one search under 30 ms, memory). These tests run
// only when CVEQUE_EXPORT names the export folder; otherwise they say
// "skipped". Nothing touches the network: the fetch stand-in reads the folder.

import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { readFileSync } from 'node:fs';
import { createDataFiles } from '../site/local/files.js';
import { parseScores, parseWeakness, scoreList, idAt, leadsRow } from '../site/local/scores.js';
import { prioritize, PRIORITY_BY_CODE } from '../site/local/rules.js';
import { searchKnowledge, knowledgeEntries } from '../site/local/products.js';
import { diskFetch } from './fixtures/local/bins.mjs';

const EXPORT = process.env.CVEQUE_EXPORT;
const BASE = 'https://export.test/';

function exportFormat() {
  if (!EXPORT) return null;
  try {
    return JSON.parse(readFileSync(path.join(EXPORT, 'index.json'), 'utf8')).format;
  } catch {
    return null;
  }
}

const SKIP = !EXPORT
  ? { skip: 'set CVEQUE_EXPORT to the export folder to run these' }
  : exportFormat() !== 2
    ? { skip: 'the export is format ' + exportFormat() + '; these tests need a format 2 export' }
    : false;

function reasonPriority(reason) {
  // The reason names the priority in its own words; the c/ parts carry both.
  if (reason.startsWith('Listed in CISA KEV')) return 'P1+';
  if (reason.startsWith('CVSS vector shows active exploitation')) return 'P1+';
  if (reason.includes('score missing')) return 'Unscored';
  const cvssMeets = /CVSS [\d.]+ meets/.test(reason);
  const epssMeets = /EPSS [^ ]+ meets/.test(reason);
  if (cvssMeets && epssMeets) return 'P1';
  if (cvssMeets) return 'P2';
  if (epssMeets) return 'P3';
  return 'P4';
}

test('the export reads through the reader: index, checksums, the whole table', SKIP, async () => {
  const seen = [];
  const files = createDataFiles({ fetch: diskFetch(EXPORT, { seen }), baseUrl: BASE });
  const index = await files.loadIndex();
  assert.equal(index.format, 2);
  assert.equal(index.defaults.cvss_threshold, 6.0);
  assert.equal(index.defaults.epss_threshold, 0.2);
  assert.equal(index.defaults.cvss_version, 3);
  assert.equal(index.limits.max_cves, 10000);
  assert.ok(index.counts.cves > 400000, 'the snapshot is the big one');

  // every request so far is a GET of a name from the index or index.json
  for (const req of seen) {
    assert.equal(req.method, 'GET');
    const name = decodeURIComponent(new URL(req.url).pathname).replace(/^\/+/, '');
    assert.ok(name === 'index.json' || Object.prototype.hasOwnProperty.call(index.files, name), name);
  }

  // the scores file: fetched (checksum and size checked by the reader),
  // parsed, and every row's priority agreed with the rules
  const scoresName = Object.keys(index.files).find((n) => n.startsWith('scores.'));
  const memoryBefore = process.memoryUsage();
  const t0 = performance.now();
  const bytes = await files.getFile(scoresName);
  const table = parseScores(bytes);
  const t1 = performance.now();
  assert.equal(table.count, index.counts.cves);
  assert.ok(t1 - t0 < 20000, 'load and parse in ' + Math.round(t1 - t0) + ' ms');

  let mismatch = 0;
  for (let i = 0; i < table.count; i++) {
    const row = table.rowAt(i);
    const inputs = table.inputsOf(row);
    const named = prioritize(
      inputs.kev,
      inputs.attacked,
      inputs.cvss,
      inputs.epss,
      index.defaults.cvss_threshold,
      index.defaults.epss_threshold
    );
    if (named.priority !== PRIORITY_BY_CODE[row.priorityCode]) mismatch++;
  }
  assert.equal(mismatch, 0, 'every stored priority code agrees with the rules');
  const memoryAfter = process.memoryUsage();
  console.log(
    'load+parse ' + Math.round(t1 - t0) + ' ms; heap ' +
      Math.round((memoryAfter.heapUsed - memoryBefore.heapUsed) / 1024) + ' KB, rss ' +
      Math.round(memoryAfter.rss / 1024 / 1024) + ' MB'
  );

  // the weakness file stands beside it, row for row
  const weaknessName = Object.keys(index.files).find((n) => n.startsWith('weakness.'));
  const weakness = parseWeakness(await files.getFile(weaknessName));
  assert.equal(weakness.length, table.count);

  // products.txt: one line per product, the count the index names
  const productsName = Object.keys(index.files).find((n) => n.startsWith('products.'));
  const text = await files.getText(productsName);
  let lines = 0;
  for (const line of text.split('\n')) {
    if (line === '') continue;
    const parts = line.split('\t');
    assert.equal(parts.length, 2, 'a line is id and count');
    assert.ok(Number.isSafeInteger(Number(parts[1])), 'the count is a number');
    lines++;
  }
  assert.equal(lines, index.counts.products);

  // the knowledge and one c/ part and one p/ bucket read and check too
  const envName = Object.keys(index.files).find((n) => n.startsWith('environment.'));
  const environment = await files.getJson(envName);
  const entries = knowledgeEntries(environment);
  assert.ok(entries.length > 100);
  const cName = Object.keys(index.files).filter((n) => n.startsWith('c/')).sort()[0];
  const part = await files.getJson(cName);
  assert.ok(Array.isArray(part.cves) && part.cves.length > 0);
  let reasonBad = 0;
  let kevBad = 0;
  let versionBad = 0;
  for (const entry of part.cves) {
    const row = table.findById(entry.cve);
    assert.ok(row, 'the c/ part names a CVE of the table: ' + entry.cve);
    if (reasonPriority(entry.reason) !== PRIORITY_BY_CODE[row.priorityCode]) reasonBad++;
    if (row.kev !== (entry.kev != null)) kevBad++;
    const versionText = row.cvss ? row.cvss.version : null;
    const entryVersion = entry.cvss ? entry.cvss.version : null;
    if (versionText !== entryVersion) versionBad++;
  }
  assert.equal(reasonBad, 0, 'the reasons of the c/ part name the stored priorities');
  assert.equal(kevBad, 0, 'the KEV bit and the KEV entry agree');
  assert.equal(versionBad, 0, 'the CVSS version agrees');
  const pNames = Object.keys(index.files).filter((n) => n.startsWith('p/'));
  const pBucket = await files.getJson(pNames[0]);
  assert.ok(pBucket && typeof pBucket === 'object');

  // the /score answer for 10,000, under a second after loading; the results
  // come in request order, because the page sorts a /score answer itself
  const ids = [];
  for (let i = 0; i < 10000; i++) ids.push(table.idAt(i));
  const tScore0 = performance.now();
  const scored = scoreList(table, ids, { thresholds: index.defaults, maxCves: index.limits.max_cves });
  const tScore1 = performance.now();
  assert.equal(scored.results.length, 10000);
  assert.ok(tScore1 - tScore0 < 1000, 'score 10,000 in ' + Math.round(tScore1 - tScore0) + ' ms');
  assert.equal(scored.results[0].cve, ids[0], 'request order');
  assert.equal(scored.results[9999].cve, ids[9999], 'request order');
  console.log('score 10,000 in ' + Math.round(tScore1 - tScore0) + ' ms');

  // rankRows is the ranking: priority, then inside P2 the leading ones first
  // (task 78), then likelihood by epss100000, then id
  const rows = ids.map((id) => table.findById(id));
  const tRank0 = performance.now();
  const ranked = table.rankRows(rows);
  const tRank1 = performance.now();
  assert.ok(tRank1 - tRank0 < 1000, 'rank 10,000 in ' + Math.round(tRank1 - tRank0) + ' ms');
  const keyOf = (row) => ({
    code: row.priorityCode,
    // the lead of task 78: a P2 row with both CISA answers known and neither
    // worked out; the code here is the row's own, as rankRows ranks without
    // thresholds
    lead: leadsRow(row, row.priorityCode) ? 1 : 0,
    noEpss: row.epss100000 === 0xffffffff ? 1 : 0,
    epss: row.epss100000 === 0xffffffff ? 0 : row.epss100000,
    cve: row.cve,
  });
  const before = (a, b) =>
    a.code < b.code ||
    (a.code === b.code &&
      (a.lead > b.lead ||
        (a.lead === b.lead &&
          (a.noEpss < b.noEpss ||
            (a.noEpss === b.noEpss &&
              (a.epss > b.epss || (a.epss === b.epss && a.cve < b.cve)))))));
  for (let i = 1; i < ranked.length; i++) {
    const ka = keyOf(ranked[i - 1]);
    const kb = keyOf(ranked[i]);
    assert.ok(before(ka, kb), 'the order holds between ' + ka.cve + ' and ' + kb.cve);
  }
  console.log('rank 10,000 in ' + Math.round(tRank1 - tRank0) + ' ms');

  // one search, cold, under 30 ms
  const t4 = performance.now();
  const hits = searchKnowledge(environment, 'log4j');
  const t5 = performance.now();
  assert.ok(hits.length > 0, 'log4j finds something');
  assert.ok(t5 - t4 < 30, 'one search in ' + (t5 - t4).toFixed(1) + ' ms');
  console.log('one search in ' + (t5 - t4).toFixed(1) + ' ms');

  // every request of the whole session was a GET of an index name
  const allowed = new Set(['index.json', ...Object.keys(index.files)]);
  for (const req of seen) {
    assert.equal(req.method, 'GET');
    const name = decodeURIComponent(new URL(req.url).pathname).replace(/^\/+/, '');
    assert.ok(allowed.has(name), 'only names of the set: ' + name);
    assert.ok(!/CVE-/i.test(name), 'no CVE id in an address');
  }
});

test('the full cases.json answers exactly as the fixture says', SKIP, async () => {
  const seen = [];
  const files = createDataFiles({ fetch: diskFetch(EXPORT, { seen }), baseUrl: BASE });
  const index = await files.loadIndex();
  const cases = await files.getJson('cases.json');
  assert.equal(cases.format, 1);
  assert.equal(cases.priorities.cases.length, 2000);
  assert.equal(cases.search.cases.length, 119);
  const { cvss_threshold, epss_threshold } = cases.priorities;
  assert.equal(cvss_threshold, 6.0);
  assert.equal(epss_threshold, 0.2);
  const bad = [];
  cases.priorities.cases.forEach((c, i) => {
    const got = prioritize(c.kev, c.attacked, c.cvss, c.epss, cvss_threshold, epss_threshold);
    if (got.priority !== c.priority || got.reason !== c.reason) {
      bad.push('case ' + i + ': ' + JSON.stringify(c) + ' gave ' + JSON.stringify(got));
    }
  });
  assert.deepEqual(bad.slice(0, 5), [], 'mismatches: ' + bad.length + ', first: ' + bad[0]);
  // and the search cases against the export's own knowledge
  const envName = Object.keys(index.files).find((n) => n.startsWith('environment.'));
  const environment = await files.getJson(envName);
  const badFirst = [];
  const badAny = [];
  for (const c of cases.search.cases) {
    const got = searchKnowledge(environment, c.word).map((e) => e.id);
    if (c.first != null && got[0] !== c.first) badFirst.push(c.word);
    if (c.any) {
      const first8 = got.slice(0, 8);
      for (const id of c.any) if (!first8.includes(id)) badAny.push(c.word + ' missing ' + id);
    }
  }
  assert.deepEqual(badFirst, []);
  assert.deepEqual(badAny, []);
});
