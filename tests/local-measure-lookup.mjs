// The lookup measurements the task asks for, on the real export, in node:
// Tomcat 9.0.80, Chrome 114.0.5735.110, linux:linux_kernel 5.15 and the 13
// systems of the mock example at once; the time of the first answer (cold for
// its product files) and of the second (the files are kept, so only the
// judging runs again), and the memory. Run it with the export named:
//
//   CVEQUE_EXPORT=<export folder> node tests/local-measure-lookup.mjs
//
// It never touches the network: the fetch stand-in reads the folder, and the
// 13 systems are read from mock/lookup-example.json, the page's own example.

import path from 'node:path';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createDataFiles } from '../site/local/files.js';
import { createLookup } from '../site/local/lookup.js';
import { diskFetch } from './fixtures/local/bins.mjs';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const EXPORT = process.env.CVEQUE_EXPORT;
if (!EXPORT) {
  console.error('CVEQUE_EXPORT must name the export folder.');
  process.exit(2);
}

const ms = (t0, t1) => (t1 - t0).toFixed(1) + ' ms';
const mb = (n) => (n / 1024 / 1024).toFixed(1) + ' MB';

const mem0 = process.memoryUsage();
const seen = [];
const files = createDataFiles({ fetch: diskFetch(EXPORT, { seen }), baseUrl: 'https://measure.test/' });

// "after the files are loaded": the index and the environment are read first,
// so the answers below are timed without that cost.
const tIdx0 = performance.now();
const index = await files.loadIndex();
const envName = Object.keys(index.files).find((n) => n.startsWith('environment.'));
const environment = await files.getJson(envName);
const tIdx1 = performance.now();
console.log('index.json + environment loaded: ' + ms(tIdx0, tIdx1) + ' (' + Object.keys(index.files).length + ' files named)');

const lookup = createLookup({ files, environment });

// One measurement: the first answer (cold for its product files) and the
// second (the product files are kept, so only the judging runs again).
async function measure(label, systems, { target = null } = {}) {
  const t0 = performance.now();
  const first = await lookup.lookup(systems);
  const t1 = performance.now();
  const second = await lookup.lookup(systems);
  const t2 = performance.now();
  const mem = process.memoryUsage();
  const affected = first.systems.reduce((n, x) => n + x.affected.length, 0);
  const maybe = first.systems.reduce((n, x) => n + x.maybe.length, 0);
  let line =
    label +
    ': first ' + ms(t0, t1) + ', second ' + ms(t1, t2) +
    ' | ' + systems.length + ' system(s), affected ' + affected + ', maybe ' + maybe +
    ' | heap ' + mb(mem.heapUsed) + ' (grew ' + mb(mem.heapUsed - mem0.heapUsed) + '), array buffers ' + mb(mem.arrayBuffers);
  if (target !== null) {
    line += ' | target ' + target + ' ms: ' + ((t1 - t0) < target ? 'MET' : 'missed');
  }
  console.log(line);
  return { first: t1 - t0, second: t2 - t1 };
}

// 1. one system: Tomcat 9.0.80
await measure('Tomcat 9.0.80 (one system)', [
  { ref: 'tomcat', products: ['apache:tomcat'], version: '9.0.80' },
]);

// 2. one system: Chrome 114.0.5735.110
await measure('Chrome 114.0.5735.110 (one system)', [
  { ref: 'chrome', products: ['google:chrome'], version: '114.0.5735.110' },
]);

// 3. the largest product: linux:linux_kernel, version 5.15
const rKernel = await measure('linux:linux_kernel 5.15 (largest product)', [
  { ref: 'kernel', products: ['linux:linux_kernel'], version: '5.15' },
], { target: 3000 });

// 4. the 13 systems of the page example at once (mock/lookup-example.json)
const example = JSON.parse(readFileSync(path.join(REPO, 'mock', 'lookup-example.json'), 'utf8'));
const batch13 = example[0].request.systems;
const r13 = await measure('13 systems at once (the mock example)', batch13, { target: 1000 });

// The memory the whole run cost and the cap the kept files work under.
const mem1 = process.memoryUsage();
console.log(
  'memory: heap ' + mb(mem1.heapUsed) + ' (grew ' + mb(mem1.heapUsed - mem0.heapUsed) + '), rss ' + mb(mem1.rss) +
    ', array buffers ' + mb(mem1.arrayBuffers)
);
console.log('the kept product files work under a 64 MB cap of raw JSON text; the least recently used file is dropped past it.');
console.log('requests made: ' + seen.length + ', all GETs of names from the index: ' + seen.every((r) => r.method === 'GET'));
console.log(
  'targets: kernel first ' + rKernel.first.toFixed(1) + ' ms, second ' + rKernel.second.toFixed(1) +
    ' ms (under 3000 ms after its file is loaded); 13 systems first ' + r13.first.toFixed(1) +
    ' ms, second ' + r13.second.toFixed(1) + ' ms (under 1000 ms)'
);