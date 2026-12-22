// The recorded library answers, compared field by field with what the files
// give. This runs only when CVEQUE_ORACLE names the oracle folder AND
// CVEQUE_EXPORT names a format 2 export; otherwise it says "skipped". The
// throwaway (tests/fixtures/local/throwaway.mjs) already checked order,
// invalid, summary, priorities and the unknown rows against the format 1
// export; this is the whole Result table, which needs format 2.
//
// The comparison follows the "A Result from the files" table of format-2.md:
// cve, priority, reason, status, cvss (score, version, severity), epss
// (score, and the percentile to the four decimals the file holds (a tie goes to the even side)), kev,
// vendor, product are compared with the library; cvss.vector, cvss.source
// and published are null in a list, so they are checked null, not against
// the library, which carries them.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { createDataFiles } from '../site/local/files.js';
import { parseScores, parseWeakness, parseNames, parseNamesText, scoreList } from '../site/local/scores.js';
import { diskFetch } from './fixtures/local/bins.mjs';

const ORACLE = process.env.CVEQUE_ORACLE;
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

const SKIP = !ORACLE || !EXPORT
  ? { skip: 'set CVEQUE_ORACLE and CVEQUE_EXPORT (a format 2 export) to run these' }
  : exportFormat() !== 2
    ? { skip: 'the export is format ' + exportFormat() + '; these tests need a format 2 export' }
    : false;

// The percentile the file holds is the library's rounded to four decimals.

async function loadExport() {
  const seen = [];
  const files = createDataFiles({ fetch: diskFetch(EXPORT, { seen }), baseUrl: BASE });
  const index = await files.loadIndex();
  const names = index.files;
  const scoresName = Object.keys(names).find((n) => /^scores\.[0-9a-f]+\.bin$/.test(n));
  const namesBinName = Object.keys(names).find((n) => /^names\.[0-9a-f]+\.bin$/.test(n));
  const namesTxtName = Object.keys(names).find((n) => /^names\.[0-9a-f]+\.txt$/.test(n));
  const table = parseScores(await files.getFile(scoresName));
  const namesTxt = await files.getText(namesTxtName);
  const nameTable = parseNames(await files.getFile(namesBinName), parseNamesText(namesTxt));
  const kevName = Object.keys(names).find((n) => /^kev\.[0-9a-f]+\.json$/.test(n));
  const kev = kevName ? await files.getJson(kevName) : {};
  const weaknessName = Object.keys(names).find((n) => /^weakness\.[0-9a-f]+\.bin$/.test(n));
  const weakness = weaknessName ? parseWeakness(await files.getFile(weaknessName)) : null;
  return { files, index, table, names: nameTable, kev, weakness, seen };
}

function compareResult(ours, library, label, bad) {
  const push = (msg) => bad.push(label + ': ' + msg);
  if (ours.cve !== library.cve) push('cve ' + ours.cve + ' != ' + library.cve);
  if (ours.priority !== library.priority) push('priority ' + ours.priority + ' != ' + library.priority);
  if (ours.reason !== library.reason) push('reason ' + JSON.stringify(ours.reason) + ' != ' + JSON.stringify(library.reason));
  if (ours.status !== library.status) push('status ' + ours.status + ' != ' + library.status);
  // cvss: score, version, severity compared; vector and source are null in a list
  if (library.cvss == null) {
    if (ours.cvss !== null) push('cvss should be null');
  } else {
    if (ours.cvss == null) push('cvss should not be null');
    else {
      if (ours.cvss.score !== library.cvss.score) push('cvss.score ' + ours.cvss.score + ' != ' + library.cvss.score);
      if (ours.cvss.version !== library.cvss.version) push('cvss.version ' + ours.cvss.version + ' != ' + library.cvss.version);
      if (ours.cvss.severity !== library.cvss.severity) push('cvss.severity ' + ours.cvss.severity + ' != ' + library.cvss.severity);
      if (ours.cvss.vector !== null) push('cvss.vector should be null in a list');
      if (ours.cvss.source !== null) push('cvss.source should be null in a list');
    }
  }
  // epss: score exact, percentile to the four decimals the file holds (a tie goes to the even side)
  if (library.epss == null) {
    if (ours.epss !== null) push('epss should be null');
  } else {
    if (ours.epss == null) push('epss should not be null');
    else {
      if (ours.epss.score !== library.epss.score) push('epss.score ' + ours.epss.score + ' != ' + library.epss.score);
      if (library.epss.percentile != null && Math.abs(ours.epss.percentile - library.epss.percentile) > 0.0000501) {
        push('epss.percentile ' + ours.epss.percentile + ' != ' + library.epss.percentile);
      }
    }
  }
  // kev, vendor, product
  if (JSON.stringify(ours.kev) !== JSON.stringify(library.kev)) push('kev ' + JSON.stringify(ours.kev) + ' != ' + JSON.stringify(library.kev));
  if (ours.vendor !== library.vendor) push('vendor ' + JSON.stringify(ours.vendor) + ' != ' + JSON.stringify(library.vendor));
  if (ours.product !== library.product) push('product ' + JSON.stringify(ours.product) + ' != ' + JSON.stringify(library.product));
  // published is null in a list
  if (ours.published !== null) push('published should be null in a list');
}

for (const [file, thresholds] of [
  ['score-default.json', null],
  ['score-custom.json', 'custom'],
]) {
  test('the files answer the library exactly: ' + file, SKIP, async () => {
    const oracle = JSON.parse(readFileSync(path.join(ORACLE, file), 'utf8'));
    const { cves, answer } = oracle;
    const used = thresholds === 'custom'
      ? { cvss_threshold: oracle.cvss_threshold, epss_threshold: oracle.epss_threshold }
      : { cvss_threshold: answer.meta.cvss_threshold, epss_threshold: answer.meta.epss_threshold };
    const { index, table, names, kev, weakness } = await loadExport();
    const got = scoreList(table, cves, {
      names,
      kev,
      weakness,
      thresholds: used,
      maxCves: index.limits.max_cves,
      index,
    });

    // the answer shape and the order
    assert.deepEqual(Object.keys(got), ['meta', 'summary', 'invalid', 'results']);
    assert.deepEqual(got.results.map((r) => r.cve), answer.results.map((r) => r.cve), 'request order');
    assert.deepEqual(got.invalid, answer.invalid, 'invalid');
    assert.deepEqual(got.summary, answer.summary, 'summary');
    // meta: the thresholds we used, the version the files hold
    assert.equal(got.meta.cvss_threshold, answer.meta.cvss_threshold);
    assert.equal(got.meta.epss_threshold, answer.meta.epss_threshold);
    assert.equal(got.meta.cvss_version, answer.meta.cvss_version);

    // every field of the Result table, row by row
    const bad = [];
    const n = Math.min(got.results.length, answer.results.length);
    for (let i = 0; i < n; i++) {
      compareResult(got.results[i], answer.results[i], 'row ' + i + ' ' + answer.results[i].cve, bad);
      if (bad.length > 20) break;
    }
    assert.deepEqual(bad.slice(0, 20), [], 'field mismatches: ' + bad.length + ' total, first: ' + bad[0]);
    console.log(file + ': ' + n + ' rows compared, ' + bad.length + ' mismatches');
  });
}
