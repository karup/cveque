// The worker, called directly in node, against the recorded library answers:
// every answer of score-default.json, score-custom.json, lookup.json,
// lookup-custom.json and lookup-multi.json, field by field with the order.
// Runs only when CVEQUE_ORACLE names the oracle folder AND CVEQUE_EXPORT
// names a format 2 export of the same day; otherwise it says "skipped".
//
// The allowed differences, and no others (task 42): meta, published, and
// cvss.vector and cvss.source null in lists (they come with getDetail), and
// epss.percentile rounded to the four decimals the file holds. Every other
// field and the order of every list is compared as it stands.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { createWorker } from '../site/local/worker.js';
import { createDataFiles } from '../site/local/files.js';
import { parseJoined } from '../site/local/lookup.js';
import { parseProductNames, searchProductNames } from '../site/local/product-names.js';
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

const recorded = (name) => JSON.parse(readFileSync(path.join(ORACLE, name), 'utf8'));

function workerOnExport(seen) {
  return createWorker({ fetch: diskFetch(EXPORT, { seen }), baseUrl: BASE });
}

// The index of the export, for the request watcher; read at the first gated
// test, never at module load (the file skips when the export is not named).
let indexFilesCache = null;

function watchRequests(seen) {
  if (!indexFilesCache) {
    indexFilesCache = JSON.parse(readFileSync(path.join(EXPORT, 'index.json'), 'utf8')).files;
  }
  for (const { url, method } of seen) {
    assert.equal(method, 'GET', 'a request that is not a GET');
    const asked = decodeURIComponent(new URL(url).pathname).replace(/^\/+/, '');
    assert.ok(
      asked === 'index.json' || Object.prototype.hasOwnProperty.call(indexFilesCache, asked),
      'an address that is not in the index: ' + asked
    );
  }
}

// One Result of a list, compared with the recorded one: every field except
// the allowed differences (meta, published, cvss.vector and cvss.source null
// in a list, epss.percentile to the four decimals).
function compareResult(ours, library, label, bad) {
  const push = (msg) => bad.push(label + ': ' + msg);
  if (ours.cve !== library.cve) push('cve ' + ours.cve + ' != ' + library.cve);
  if (ours.priority !== library.priority) push('priority ' + ours.priority + ' != ' + library.priority);
  if (ours.reason !== library.reason) push('reason ' + JSON.stringify(ours.reason) + ' != ' + JSON.stringify(library.reason));
  if (ours.status !== library.status) push('status ' + ours.status + ' != ' + library.status);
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
  if (JSON.stringify(ours.kev) !== JSON.stringify(library.kev)) push('kev ' + JSON.stringify(ours.kev) + ' != ' + JSON.stringify(library.kev));
  if (ours.vendor !== library.vendor) push('vendor ' + JSON.stringify(ours.vendor) + ' != ' + JSON.stringify(library.vendor));
  if (ours.product !== library.product) push('product ' + JSON.stringify(ours.product) + ' != ' + JSON.stringify(library.product));
  if (ours.published !== null) push('published should be null in a list');
}

for (const [file, thresholdsOf] of [
  ['score-default.json', (o) => ({ cvss_threshold: o.answer.meta.cvss_threshold, epss_threshold: o.answer.meta.epss_threshold })],
  ['score-custom.json', (o) => ({ cvss_threshold: o.cvss_threshold, epss_threshold: o.epss_threshold })],
]) {
  test('the worker answers the recorded score answer: ' + file, SKIP, async () => {
    const oracle = recorded(file);
    const seen = [];
    const worker = workerOnExport(seen);
    const got = await worker.dispatch('score', [oracle.cves, thresholdsOf(oracle)]);
    watchRequests(seen);

    // the answer shape and the order
    assert.deepEqual(Object.keys(got), ['meta', 'summary', 'invalid', 'results']);
    assert.deepEqual(got.results.map((r) => r.cve), oracle.answer.results.map((r) => r.cve), 'request order');
    assert.deepEqual(got.invalid, oracle.answer.invalid, 'invalid');
    assert.deepEqual(got.summary, oracle.answer.summary, 'summary');
    // meta: the thresholds we used and the version the files hold
    assert.equal(got.meta.cvss_threshold, oracle.answer.meta.cvss_threshold);
    assert.equal(got.meta.epss_threshold, oracle.answer.meta.epss_threshold);
    assert.equal(got.meta.cvss_version, oracle.answer.meta.cvss_version);

    // every field of every Result, row by row
    const bad = [];
    const n = Math.min(got.results.length, oracle.answer.results.length);
    for (let i = 0; i < n; i++) {
      compareResult(got.results[i], oracle.answer.results[i], 'row ' + i + ' ' + oracle.answer.results[i].cve, bad);
      if (bad.length > 20) break;
    }
    assert.deepEqual(bad.slice(0, 20), [], 'field mismatches: ' + bad.length + ' total, first: ' + bad[0]);
    console.log(file + ': ' + n + ' rows compared, ' + bad.length + ' mismatches');
  });
}

for (const name of ['lookup.json', 'lookup-custom.json', 'lookup-multi.json']) {
  test('the worker answers the recorded lookup answer: ' + name, SKIP, async () => {
    const seen = [];
    const worker = workerOnExport(seen);
    let systems = 0;
    let results = 0;
    for (const part of recorded(name)) {
      const thresholds = part.cvss_threshold != null
        ? { cvss_threshold: part.cvss_threshold, epss_threshold: part.epss_threshold }
        : null;
      // the recorded results carry no facts, so the call asks for none
      const answer = await worker.dispatch('lookup', [part.systems, { facts: false, thresholds }]);
      part.answer.systems.forEach((want, i) => {
        systems++;
        assert.deepEqual(answer.systems[i], want, 'system ' + JSON.stringify(part.systems[i]));
      });
      if (part.answer.results) {
        const ours = answer.results.map((r) => r.cve);
        const theirs = part.answer.results.map((r) => r.cve);
        assert.deepEqual(ours, theirs, 'results order');
        const bad = [];
        const n = Math.min(answer.results.length, part.answer.results.length);
        for (let i = 0; i < n; i++) {
          compareResult(answer.results[i], part.answer.results[i], 'result ' + i + ' ' + part.answer.results[i].cve, bad);
          if (bad.length > 20) break;
        }
        assert.deepEqual(bad.slice(0, 20), [], 'field mismatches: ' + bad.length + ' total, first: ' + bad[0]);
        results += n;
      }
    }
    watchRequests(seen);
    assert.ok(systems > 0, 'the parts hold systems');
    console.log(name + ': ' + systems + ' systems and ' + results + ' results compared');
  });
}

// The product search answers as the library, with the order, on the real
// products.txt and the real joined groups. The search logic of the worker
// (product-names.js over the parsed names and the joined maps of the
// environment file) is compared entry for entry; the worker's own guard on the
// query length is the API's, tested in local-worker.test.js, and one recorded
// query is a single character, so the logic is asked here directly.
test('the product search answers as the library, with the order', SKIP, async () => {
  const seen = [];
  const files = createDataFiles({ fetch: diskFetch(EXPORT, { seen }), baseUrl: BASE });
  const index = await files.loadIndex();
  const names = (start, end) => Object.keys(index.files).find((n) => n.startsWith(start) && n.endsWith(end));
  const rows = parseProductNames(await files.getText(names('products.', '.txt')));
  const joined = parseJoined(await files.getJson(names('environment.', '.json')));
  for (const { q, limit, products } of recorded('products.json')) {
    assert.deepEqual(searchProductNames(rows, q, limit, joined), products, q + ' / ' + limit);
  }
  watchRequests(seen);
});
