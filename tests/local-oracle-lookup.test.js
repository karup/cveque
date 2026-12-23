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
import {
  judge,
  compareVersions,
  normalizeVersion,
  answerVersion,
  otherNumbering,
  foreignNumbering,
  inVersionLine,
  sameWalkLine,
  fixedInLine,
} from '../site/local/versions.js';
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

// The recorded lookups and the systems they hold at least: lookup.json is a
// few hundred single products, lookup-multi several products in one system,
// the review ones the systems of the independent review (80 of them, one per
// part), and the walk one the versions of long lines.
for (const [name, minSystems] of [
  ['lookup.json', 100],
  ['lookup-custom.json', 100],
  ['lookup-multi.json', 100],
  ['lookup-review.json', 50],
  ['lookup-review-custom.json', 40],
  ['lookup-walk.json', 400],
]) {
  test('the browser answers as the library recorded it: ' + name, SKIP, async () => {
    const seen = [];
    const { lookup, index } = await realLookup(seen);
    let systems = 0;
    for (const part of recorded(name)) {
      const thresholds =
        part.cvss_threshold != null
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
    assert.ok(systems >= minSystems, 'the file holds the systems it should: ' + systems);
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

// The version pairs and texts of the review: every comparison, the other
// numbering, the foreign numbering, the two version lines, the fixed-in-line
// rule and the two text rules, on 22,000 pairs of real and odd texts.
test('every version pair and text answers as the library recorded it', SKIP, (t) => {
  if (!existsSync(path.join(ORACLE, 'versions.json'))) return t.skip('versions.json is not there');
  const { pairs, texts } = recorded('versions.json');
  assert.ok(pairs.length > 20000 && texts.length > 4000, 'the file holds the pairs and texts it should');
  for (const [a, b, cmp, other, foreign, sameLine, sameWalk, fixedIn] of pairs) {
    const got = [
      compareVersions(a, b),
      otherNumbering(a, b),
      foreignNumbering(a, b),
      inVersionLine(a, b),
      sameWalkLine(a, b),
      fixedInLine(a, { end: b, end_incl: 0 }),
    ];
    assert.deepEqual(got, [cmp, other, foreign, sameLine, sameWalk, fixedIn], JSON.stringify([a, b]));
  }
  for (const [text, norm, answer] of texts) {
    assert.deepEqual([normalizeVersion(text), answerVersion(text)], [norm, answer], JSON.stringify(text));
  }
});
