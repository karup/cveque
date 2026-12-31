// Builds the folder of the public site: the page, and the data files of the
// library beside it. Then it asks the finished folder a few questions, the
// way a browser would; a set that cannot answer them is never published.
//
//   node tools/build-site.mjs <data folder> <new folder>
//
// The data folder is what `python -m cveque_lib export` writes. A plain host
// packs some kinds of files and not others, and the plain set is ten times
// the size. So the packed bytes (the .gz beside each file) go up under the
// plain name, and the page unpacks them itself (site/local/files.js).
// index.json stays plain. Only files the index names are copied.
//
// CVEQUE_COUNTER names the visit counter of the site (withCounter); a build
// without it has none.
import { cpSync, copyFileSync, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createDataFiles } from '../site/local/files.js';
import { createWorker } from '../site/local/worker.js';

const SITE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'site');
// GitHub Pages takes 1 GB; well before that somebody should look.
const MAX_BYTES = 500 * 1024 * 1024;
// Test cases for other implementations; the page never reads them.
const LEFT_OUT = new Set(['cases.json']);
const BASE = 'https://site.invalid/data/';
// The least a whole set holds. On 25 December 2026 it was 453,550 CVEs,
// 434,025 EPSS scores and 1,869 on CISA's list, and the lists only grow. A
// source that sends half a file must not lower priorities on the site.
const LEAST = { cves: 440000, epss: 415000, kev: 1750 };
const MAX_EPSS_AGE_DAYS = 5;

/**
 * The page with a visit counter: its address in the head, and the picture it
 * asks for in the content policy, nothing more. `code` is the name of a
 * GoatCounter site; without one the page stays as it is, so a fork counts
 * nothing until its owner names a counter of their own.
 */
export function withCounter(html, code) {
  if (!code) return html;
  if (!/^[a-z0-9][a-z0-9-]{0,49}$/.test(code)) throw new Error('CVEQUE_COUNTER is not the name of a GoatCounter site.');
  const address = `https://${code}.goatcounter.com/count`;
  const policy = "img-src 'self';";
  const referrer = '<meta name="referrer" content="no-referrer">';
  if (html.split(policy).length !== 2 || html.split(referrer).length !== 2) {
    throw new Error('The head of the page has no place for the counter.');
  }
  return html
    .replace(policy, `img-src 'self' ${address};`)
    .replace(referrer, `${referrer}\n<meta name="visit-counter" content="${address}">`);
}

/** Copies the page and the data into a new folder: {files, bytes}. */
export function assemble(dataDir, outDir, counter = '') {
  if (existsSync(outDir)) throw new Error('The new folder is already there: ' + outDir);
  const index = JSON.parse(readFileSync(path.join(dataDir, 'index.json'), 'utf8'));
  cpSync(SITE, outDir, { recursive: true });
  const page = path.join(outDir, 'index.html');
  writeFileSync(page, withCounter(readFileSync(page, 'utf8'), counter));
  const dataOut = path.join(outDir, 'data');
  mkdirSync(dataOut, { recursive: true });
  copyFileSync(path.join(dataDir, 'index.json'), path.join(dataOut, 'index.json'));
  let files = 1;
  let bytes = statSync(path.join(dataOut, 'index.json')).size;
  for (const name of Object.keys(index.files)) {
    if (LEFT_OUT.has(name)) continue;
    const from = path.join(dataDir, name);
    const to = path.join(dataOut, name);
    if (!path.resolve(to).startsWith(path.resolve(dataOut) + path.sep)) {
      throw new Error('The index names a file outside the set: ' + name);
    }
    mkdirSync(path.dirname(to), { recursive: true });
    copyFileSync(existsSync(from + '.gz') ? from + '.gz' : from, to);
    files += 1;
    bytes += statSync(to).size;
  }
  return { files, bytes };
}

// A fetch that reads the finished folder, so the page's own reader and rules
// are what answers here.
function folderFetch(dataOut) {
  return async (url) => {
    const file = path.join(dataOut, String(url).slice(BASE.length));
    return existsSync(file)
      ? new Response(readFileSync(file), { status: 200 })
      : new Response(null, { status: 404 });
  };
}

/**
 * What stands against publishing a set, in plain sentences; [] when nothing
 * does. A source that did not answer today but keeps its last good rows
 * ("stale") is fine; one with nothing at all is not: the page would call
 * CVEs harmless that it knows nothing about.
 */
export function problemsOf(index, sources, week) {
  const problems = [];
  for (const [key, least] of Object.entries(LEAST)) {
    const count = index.counts && index.counts[key];
    if (!(count >= least)) problems.push(`Only ${count} ${key}, at least ${least} expected.`);
  }
  const age = (Date.parse(index.built_at) - Date.parse(index.epss_date)) / 86400000;
  if (!(age <= MAX_EPSS_AGE_DAYS)) problems.push(`The EPSS scores are of ${index.epss_date}.`);
  const list = sources && Array.isArray(sources.sources) ? sources.sources : [];
  if (list.length === 0) problems.push('The set names no sources.');
  for (const source of list) {
    if (source.status !== 'ok' && source.status !== 'stale') {
      problems.push(`The source ${source.id} has no data.`);
    }
  }
  if (sources && sources.not_loaded) problems.push('A source plugin did not load.');
  if (!week || !(week.total > 0) || !Array.isArray(week.first)) problems.push('The first page has no CVEs.');
  return problems;
}

/** Reads every file through the page's reader and asks for a few answers. */
export async function verify(outDir) {
  const fetch = folderFetch(path.join(outDir, 'data'));
  const reader = createDataFiles({ fetch, baseUrl: BASE });
  const index = await reader.loadIndex();
  for (const name of Object.keys(index.files)) {
    if (!LEFT_OUT.has(name)) await reader.getFile(name); // size and checksum
  }
  const worker = createWorker({ fetch, baseUrl: BASE });
  for (const period of ['day', 'month', 'year']) await worker.dispatch('getOverview', [period]); // throws when one is missing
  const week = await worker.dispatch('getOverview', ['week']);
  const sourcesName = Object.keys(index.files).find((n) => /^sources\.[0-9a-f]+\.json$/.test(n));
  const sources = sourcesName ? await reader.getJson(sourcesName) : null;
  const problems = problemsOf(index, sources, week);
  if (problems.length > 0) throw new Error(problems.join('\n'));
  for (const source of sources.sources) {
    if (source.status === 'stale') console.log(`${source.id} did not answer today, its last good data stays.`);
  }
  // Log4Shell stands on CISA's list, and the second id does not exist.
  const { results } = await worker.dispatch('score', [['CVE-2021-44228', 'CVE-1999-9999999']]);
  const known = results.find((r) => r.cve === 'CVE-2021-44228');
  const unknown = results.find((r) => r.cve === 'CVE-1999-9999999');
  if (!known || known.priority !== 'P1+') throw new Error('CVE-2021-44228 is not P1+.');
  if (!unknown) throw new Error('An unknown CVE got no row.');
  await worker.dispatch('getDetail', ['CVE-2021-44228']);
  return index;
}

async function main([dataDir, outDir]) {
  if (!dataDir || !outDir) throw new Error('usage: node tools/build-site.mjs <data folder> <new folder>');
  const { files, bytes } = assemble(dataDir, outDir, process.env.CVEQUE_COUNTER);
  if (bytes > MAX_BYTES) throw new Error('The data is ' + Math.round(bytes / 1e6) + ' MB, more than planned.');
  const index = await verify(outDir);
  console.log(`${files} data files, ${(bytes / 1e6).toFixed(1)} MB, ${index.counts.cves} CVEs, ` +
    `built ${index.built_at}, EPSS of ${index.epss_date}: checked`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main(process.argv.slice(2)).catch((err) => {
    console.error(err && err.message ? err.message : String(err));
    process.exit(1);
  });
}
