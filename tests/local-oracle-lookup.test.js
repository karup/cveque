// The browser's lookup against answers recorded from the library on the real
// data: every field of every system except meta, with the order of the lists.
// Runs only when CVEQUE_ORACLE names the folder of the recorded answers and
// CVEQUE_EXPORT a full export of the same day; otherwise it says "skipped".
//
// lookup.json: single products. lookup-custom.json: other thresholds, with
// the results. lookup-multi.json: several products in one system.
// fuzz-judge.json: 150,000 real rows against real and altered versions.

import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { createDataFiles } from '../site/local/files.js';
import { createLookup } from '../site/local/lookup.js';
import { judge } from '../site/local/versions.js';
import { parseNames, parseNamesText, parseScores, parseWeakness } from '../site/local/scores.js';
import { diskFetch } from './fixtures/local/bins.mjs';

const ORACLE = process.env.CVEQUE_ORACLE;
const EXPORT = process.env.CVEQUE_EXPORT;
const SKIP = !ORACLE || !EXPORT ? { skip: 'set CVEQUE_ORACLE and CVEQUE_EXPORT to run these' } : {};
const recorded = (name) => JSON.parse(readFileSync(path.join(ORACLE, name), 'utf8'));

async function realLookup(seen) {
  const files = createDataFiles({ fetch: diskFetch(EXPORT, { seen }), baseUrl: 'https://export.test/' });
  const index = await files.loadIndex();
  const named = (start, end) => Object.keys(index.files).find((n) => n.startsWith(start) && n.endsWith(end));
  const lookup = createLookup({
    files,
    environment: await files.getJson(named('environment.', '.json')),
    table: parseScores(await files.getFile(named('scores.', '.bin'))),
    names: parseNames(await files.getFile(named('names.', '.bin')), parseNamesText(await files.getText(named('names.', '.txt')))),
    kev: await files.getJson(named('kev.', '.json')),
    weakness: parseWeakness(await files.getFile(named('weakness.', '.bin'))),
  });
  return { lookup, index };
}

for (const name of ['lookup.json', 'lookup-custom.json', 'lookup-multi.json']) {
  test('the browser answers as the library recorded it: ' + name, SKIP, async () => {
    const seen = [];
    const { lookup, index } = await realLookup(seen);
    let systems = 0;
    for (const part of recorded(name)) {
      const thresholds = part.cvss_threshold
        ? { cvss_threshold: part.cvss_threshold, epss_threshold: part.epss_threshold }
        : null;
      const answer = await lookup.lookup(part.systems, { thresholds });
      part.answer.systems.forEach((want, i) => {
        systems++;
        assert.deepEqual(answer.systems[i], want, 'system ' + JSON.stringify(part.systems[i]));
      });
      if (part.answer.results) {
        const short = (r) => [r.cve, r.priority, r.reason, r.status, r.kev, r.vendor, r.product];
        assert.deepEqual(answer.results.map(short), part.answer.results.map(short));
      }
    }
    assert.ok(systems > 100);
    // no address holds anything but a name of the index
    for (const { url, method } of seen) {
      assert.equal(method, 'GET');
      const asked = url.replace(/^.*export\.test\//, '');
      assert.ok(asked === 'index.json' || index.files[asked], 'an address that is not in the index');
    }
  });
}

test('every real row is judged as the library judges it', SKIP, (t) => {
  if (!existsSync(path.join(ORACLE, 'fuzz-judge.json'))) return t.skip('fuzz-judge.json is not there');
  for (const [row, version, exacts, want] of recorded('fuzz-judge.json')) {
    const got = judge(row, version, exacts ? new Set(exacts) : null);
    assert.deepEqual([got.verdict, got.why, got.fixed_in, got.last_affected], want, JSON.stringify([row, version, exacts]));
  }
});
