// The product search measurements, on the real export, in node: parseJoined
// and searchProductNames with the joined groups of today and with about 5,500
// groups (the joined file the library is moving to), and the whole ask of one
// field key press (the worker parses the joined file and searches with it).
// Run it with the export named:
//
//   CVEQUE_EXPORT=<export folder> node tests/local-measure-names.mjs
//   CVEQUE_TWINS=<twins2.json>      optional: the groups the library counts
//                                   on joining next; without it the script
//                                   makes its own ~5,500 groups from the
//                                   names in the data.
//
// It never touches the network: the fetch stand-in reads the folder.

import path from 'node:path';
import { readFileSync, existsSync } from 'node:fs';
import { createDataFiles } from '../site/local/files.js';
import { parseJoined } from '../site/local/lookup.js';
import { parseProductNames, searchProductNames } from '../site/local/product-names.js';
import { diskFetch } from './fixtures/local/bins.mjs';

const EXPORT = process.env.CVEQUE_EXPORT;
if (!EXPORT) {
  console.error('CVEQUE_EXPORT must name the export folder.');
  process.exit(2);
}

const ms = (t0, t1) => (t1 - t0).toFixed(1) + ' ms';
const TARGET_MS = 60; // one search with the real names stays under this

const files = createDataFiles({ fetch: diskFetch(EXPORT), baseUrl: 'https://measure.test/' });
const index = await files.loadIndex();
const named = (start, end) => Object.keys(index.files).find((n) => n.startsWith(start) && n.endsWith(end));
const environment = await files.getJson(named('environment.', '.json'));
const rows = parseProductNames(await files.getText(named('products.', '.txt')));
console.log('rows: ' + rows.length + ' product names');

// The joined of today, from the export's own environment file.
const todayGroups = environment.joined && environment.joined.joined ? environment.joined.joined.length : 0;
const today = parseJoined(environment);
console.log('the joined file of the export holds ' + todayGroups + ' groups');

// The joined file of tomorrow: about 5,500 groups. From twins2.json when it
// is named (each item is a list of [count, name], the first name the id), else
// made from the names in the data: pairs of rows, five and a half thousand
// groups of two names. The groups of the export stay in, as they would in the
// file of tomorrow; a name the export's file already holds never joins twice.
function tomorrowGroups() {
  const own = environment.joined && environment.joined.joined ? environment.joined.joined : [];
  const taken = new Set();
  for (const g of own) {
    taken.add(g.id);
    for (const n of g.same || []) taken.add(n);
    for (const n of g.see || []) taken.add(n);
  }
  const twins = process.env.CVEQUE_TWINS;
  const groups = [];
  let source = 'made from the data';
  if (twins && existsSync(twins)) {
    source = 'the real names of twins2.json';
    for (const item of JSON.parse(readFileSync(twins, 'utf8'))) {
      const names = item.map((pair) => pair[1]);
      if (names.length < 2 || taken.has(names[0])) continue;
      const same = names.slice(1).filter((n) => !taken.has(n));
      taken.add(names[0]);
      for (const n of same) taken.add(n);
      groups.push({ id: names[0], same, cves: 0 });
    }
  } else {
    for (let i = 0; i + 1 < rows.length && groups.length < 5500; i += 2) {
      const id = rows[i].id;
      const other = rows[i + 1].id;
      if (id === other || taken.has(id) || taken.has(other)) continue;
      taken.add(id);
      taken.add(other);
      groups.push({ id, same: [other], cves: 0 });
    }
  }
  // the export's own groups stand in too: their names are the ones the twins
  // and the pairs above never took
  groups.push(...own);
  return { groups, source };
}

const tomorrow = tomorrowGroups();
const big = parseJoined({ joined: { joined: tomorrow.groups } });
console.log(
  'the joined file of tomorrow holds ' + tomorrow.groups.length + ' groups and ' +
    big.sameOf.size + ' names (' + tomorrow.source + ')'
);
const tomorrowEnv = { joined: { joined: tomorrow.groups } };

// One timing: the body run `runs` times, the middle of them reported.
function timing(label, runs, body, { target = null } = {}) {
  for (let i = 0; i < runs; i++) body(); // warm: the vendor forms are worked out once
  const times = [];
  for (let i = 0; i < runs; i++) {
    const t0 = performance.now();
    body();
    times.push(performance.now() - t0);
  }
  times.sort((a, b) => a - b);
  const mid = times[Math.floor(times.length / 2)];
  let line = label + ': ' + ms(0, mid) + ' (of ' + times.map((t) => t.toFixed(1)).join(', ') + ')';
  if (target !== null) line += ' | target ' + target + ' ms: ' + (mid < target ? 'MET' : 'missed');
  console.log(line);
  return mid;
}

// parseJoined over every name of both files.
timing('parseJoined, the joined file of today (' + todayGroups + ' groups)', 5, () => parseJoined(environment), { target: TARGET_MS });
timing('parseJoined, the joined file of tomorrow (~5,500 groups)', 5, () => parseJoined(tomorrowEnv), { target: TARGET_MS });

// The queries a field types: one word, a maker and a product, a text that
// finds many rows, a text that finds nothing.
const QUERIES = ['nginx', 'windows', 'microsoft project', 'cisco ios', 'apache', 'zzzqqqxxx'];
for (const q of QUERIES) {
  timing('searchProductNames ' + JSON.stringify(q) + ', today', 5, () => searchProductNames(rows, q, 20, today), { target: TARGET_MS });
}
for (const q of QUERIES) {
  timing('searchProductNames ' + JSON.stringify(q) + ', tomorrow', 5, () => searchProductNames(rows, q, 20, big), { target: TARGET_MS });
}

// The whole ask of one key press, as the worker makes it: the joined file is
// parsed and the search runs with it. This is the per-key-press walk.
timing('one key press, today (parseJoined + search)', 5, () => {
  const joined = parseJoined(environment);
  searchProductNames(rows, 'microsoft project', 20, joined);
}, { target: TARGET_MS });
timing('one key press, tomorrow (parseJoined + search)', 5, () => {
  const joined = parseJoined(tomorrowEnv);
  searchProductNames(rows, 'microsoft project', 20, joined);
}, { target: TARGET_MS });

console.log('the target: one search with the real names stays under ' + TARGET_MS + ' ms.');
