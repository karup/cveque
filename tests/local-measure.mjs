// The measurements the task asks for, on the real export, in node:
// load and parse the scores, rank 10,000 CVEs, one search, and the memory.
// Run it with the export named:
//
//   CVEQUE_EXPORT=<export folder> node tests/local-measure.mjs
//
// It never touches the network: the fetch stand-in reads the folder.

import path from 'node:path';
import { createDataFiles } from '../site/local/files.js';
import { parseScores, parseWeakness, scoreList } from '../site/local/scores.js';
import { searchKnowledge, knowledgeEntries } from '../site/local/products.js';
import { diskFetch } from './fixtures/local/bins.mjs';

const EXPORT = process.env.CVEQUE_EXPORT;
if (!EXPORT) {
  console.error('CVEQUE_EXPORT must name the export folder.');
  process.exit(2);
}

// The reader reads format 2 only; the measurements wait for a format 2 export.
{
  const { readFileSync } = await import('node:fs');
  let format = null;
  try {
    format = JSON.parse(readFileSync(path.join(EXPORT, 'index.json'), 'utf8')).format;
  } catch {
    format = null;
  }
  if (format !== 2) {
    console.log('SKIP: the export is format ' + format + '; these measurements need a format 2 export.');
    process.exit(0);
  }
}

const ms = (t0, t1) => (t1 - t0).toFixed(1) + ' ms';
const kb = (n) => Math.round(n / 1024) + ' KB';

const seen = [];
const files = createDataFiles({ fetch: diskFetch(EXPORT, { seen }), baseUrl: 'https://measure.test/' });

// memory before anything
const mem0 = process.memoryUsage();

// load the index
const tIndex0 = performance.now();
const index = await files.loadIndex();
const tIndex1 = performance.now();
console.log('index.json: ' + ms(tIndex0, tIndex1) + ' (' + Object.keys(index.files).length + ' files named)');

// load and parse the scores, checksum and size checked by the reader
const scoresName = Object.keys(index.files).find((n) => n.startsWith('scores.'));
const tLoad0 = performance.now();
const bytes = await files.getFile(scoresName);
const tLoad1 = performance.now();
const table = parseScores(bytes);
const tParse1 = performance.now();
console.log('scores.bin fetch (checksum, size): ' + ms(tLoad0, tLoad1) + ' for ' + kb(bytes.length));
console.log('scores.bin parse: ' + ms(tLoad1, tParse1) + ' for ' + table.count + ' rows');
console.log('load and parse together: ' + ms(tLoad0, tParse1));

// the weakness file beside it
const weaknessName = Object.keys(index.files).find((n) => n.startsWith('weakness.'));
const tWeak0 = performance.now();
const weakness = parseWeakness(await files.getFile(weaknessName));
const tWeak1 = performance.now();
console.log('weakness.bin fetch and parse: ' + ms(tWeak0, tWeak1) + ' for ' + weakness.length + ' rows');

// rank 10,000 CVEs, the first 10,000 rows of the table
const ids = [];
for (let i = 0; i < 10000; i++) ids.push(table.idAt(i));
const tRank0 = performance.now();
const scored = scoreList(table, ids, { thresholds: index.defaults, maxCves: index.limits.max_cves });
const tRank1 = performance.now();
console.log('rank 10,000 CVEs: ' + ms(tRank0, tRank1) + ' (target under 1000 ms), ' + scored.results.length + ' rows back');

// one search, cold: the knowledge is read, checked and searched
const envName = Object.keys(index.files).find((n) => n.startsWith('environment.'));
const environment = await files.getJson(envName);
const tSearch0 = performance.now();
const hits = searchKnowledge(environment, 'log4j');
const tSearch1 = performance.now();
console.log('one search ("log4j"), cold: ' + ms(tSearch0, tSearch1) + ' (target under 30 ms), ' + hits.length + ' hits');
const tSearch2 = performance.now();
const hits2 = searchKnowledge(environment, 'active directory');
const tSearch3 = performance.now();
console.log('one search ("active directory"), warm: ' + ms(tSearch2, tSearch3));

// the memory the whole run cost
const mem1 = process.memoryUsage();
console.log('memory: heap ' + kb(mem1.heapUsed) + ' (grew ' + kb(mem1.heapUsed - mem0.heapUsed) + '), rss ' + kb(mem1.rss) + ', array buffers ' + kb(mem1.arrayBuffers));
console.log('requests made: ' + seen.length + ', all GETs of names from the index: ' + seen.every((r) => r.method === 'GET'));
