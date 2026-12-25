// The helpers the end-to-end parts share: the check line, the wait for a page
// state, the page state expression, the real ids for the pager, the dev server
// starter, a free port asked from the system, and the part bootstrap (check and
// open with cleanup). No npm packages.
import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import net from 'node:net';
import { fileURLToPath } from 'node:url';
import { open as cdpOpen, sleep, findChrome } from './cdp.mjs';

export const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
export { sleep, findChrome };

// The check line of the run, as the old run.mjs wrote it, with an ASCII
// separator: "PASS name - detail" or "FAIL name - detail".
export function makeCheck() {
  let failures = 0;
  const failed = [];
  const check = (name, ok, detail = '') => {
    console.log((ok ? 'PASS ' : 'FAIL ') + name + (detail ? ' - ' + detail : ''));
    if (!ok) {
      failures += 1;
      failed.push(name);
    }
  };
  return { check, stats: () => ({ failures, failed }) };
}

// The first `count` CVE ids of the real mock set, read from the packed file.
// The set is the data the page ranks, so the pager answers with real numbers.
export function pagerIds(count) {
  const packed = JSON.parse(zlib.gunzipSync(readFileSync(path.join(REPO, 'mock', 'data.json.gz'))).toString('utf8'));
  const ids = [];
  for (const name of Object.keys(packed.files)) {
    if (!/^c\//.test(name)) continue;
    const file = JSON.parse(Buffer.from(packed.files[name], 'base64').toString('utf8'));
    for (const entry of file.cves || []) ids.push(entry.cve);
  }
  return ids.slice(0, count);
}

// A free port, asked from the system: bind a server to port 0, read the port
// the system gave it, let it go. Never a random guess.
export async function getFreePort() {
  const srv = net.createServer();
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const port = srv.address().port;
  await new Promise((resolve) => srv.close(resolve));
  return port;
}

// Start a dev server and wait until it answers. The build date is a value of
// the test server (task 70): it replaces only built_at in the served index, so
// no result depends on the day the run happens. A server without it serves the
// packed date.
export async function startServer(mode, port, builtAt) {
  const args = [path.join(REPO, 'dev.mjs'), '--port=' + port];
  if (mode) args.push('--mock' + (mode === 'plain' ? '' : '=' + mode));
  if (builtAt) args.push('--built-at=' + builtAt);
  const child = spawn(process.execPath, args, { stdio: 'ignore' });
  for (let i = 0; i < 60; i++) {
    try {
      await fetch('http://127.0.0.1:' + port + '/data/index.json');
      return child;
    } catch {
      await sleep(120);
    }
  }
  child.kill();
  throw new Error('dev server did not start on port ' + port);
}

export async function waitFor(page, expression, timeoutMs = 6000) {
  const began = Date.now();
  for (;;) {
    if (await page.ev(expression)) return true;
    if (Date.now() - began > timeoutMs) return false;
    await sleep(120);
  }
}

export const state = `({
  headline: document.querySelector('#headline').textContent,
  subline: document.querySelector('#subline').textContent,
  note: document.querySelector('#file-note').textContent,
  bannerHidden: document.querySelector('#banner').hidden,
  bannerText: document.querySelector('#banner-text').textContent,
  // the CVE id is the first text of the cell: the "Public exploit" label of
  // task 69 stands after it as its own span
  rows: [...document.querySelectorAll('#table-body tr.row .c-id')].map((n) => (n.firstChild ? n.firstChild.textContent : '')),
  invalid: document.querySelector('#invalid-line').textContent,
  pager: getComputedStyle(document.querySelector('#pager')).display,
  scrollX: document.documentElement.scrollWidth - window.innerWidth,
})`;

// The open of a part: every page it opens is tracked, and every page is closed
// when the part ends or the process gets a signal, so no browser is left.
export function makeOpen() {
  const pages = new Set();
  const open = async (...args) => {
    const page = await cdpOpen(...args);
    pages.add(page);
    return page;
  };
  let closed = false;
  const closeAll = () => {
    if (closed) return;
    closed = true;
    for (const page of pages) {
      try {
        page.close();
      } catch {
        // already gone
      }
    }
    pages.clear();
  };
  return { open, closeAll };
}