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
// the test server: it replaces only built_at in the served index, so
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
  // the CVE id is the first text of the cell: the "Public exploit" label
  // stands after it as its own span
  rows: [...document.querySelectorAll('#table-body tr.row .c-id')].map((n) => (n.firstChild ? n.firstChild.textContent : '')),
  invalid: document.querySelector('#invalid-line').textContent,
  pager: getComputedStyle(document.querySelector('#pager')).display,
  scrollX: document.documentElement.scrollWidth - window.innerWidth,
})`;

// Answer the three repo hosts inside the test, from mock/repos/, so no browser
// check ever touches the network. Fetch.requestPaused is answered with the
// bodies the page expects; a small delay keeps the progress lines visible.
export async function answerRepos(page, { delayMs = 40 } = {}) {
  const services = JSON.parse(
    readFileSync(path.join(REPO, 'mock', 'repos', 'services.json'), 'utf8')
  );
  const sbomBody = (purls) => ({
    sbom: { packages: purls.map((p) => ({ externalRefs: [{ referenceType: 'purl', referenceLocator: p }] })) },
  });
  // every answer carries the CORS header, or the browser blocks the cross-origin
  // read and the page sees a failure instead of the answer
  const CORS = { name: 'access-control-allow-origin', value: '*' };
  const fulfill = async (requestId, code, body, headers) => {
    if (delayMs) await sleep(delayMs);
    const list = headers ? headers.slice() : [];
    if (!list.some((h) => h.name.toLowerCase() === 'access-control-allow-origin')) list.push(CORS);
    if (!list.some((h) => h.name.toLowerCase() === 'content-type')) {
      list.unshift({ name: 'content-type', value: 'application/json; charset=utf-8' });
    }
    await page.send('Fetch.fulfillRequest', {
      requestId,
      responseCode: code,
      responseHeaders: list,
      body: Buffer.from(JSON.stringify(body)).toString('base64'),
    });
  };
  await page.send('Fetch.enable', {
    patterns: [
      { urlPattern: '*://api.github.com/*' },
      { urlPattern: '*://raw.githubusercontent.com/*' },
      { urlPattern: '*://api.osv.dev/*' },
    ],
  });
  page.on('Fetch.requestPaused', async (params) => {
    const req = params.request;
    const url = new URL(req.url);
    const host = url.hostname;
    try {
      // a preflight (the OSV POST is not a simple request): answer it, or the
      // real ask never goes out
      if (req.method === 'OPTIONS') {
        if (delayMs) await sleep(delayMs);
        await page.send('Fetch.fulfillRequest', {
          requestId: params.requestId,
          responseCode: 204,
          responseHeaders: [
            CORS,
            { name: 'access-control-allow-methods', value: 'GET, POST, OPTIONS' },
            { name: 'access-control-allow-headers', value: 'content-type' },
            { name: 'access-control-max-age', value: '600' },
          ],
          body: '',
        });
        return;
      }
      if (host === 'api.github.com') {
        const m = url.pathname.match(/^\/repos\/([^/]+)\/([^/]+)\/(.+)$/);
        const repoKey = m ? m[1].toLowerCase() + '/' + m[2].toLowerCase() : '';
        const entry = services.repos[repoKey] || {};
        if (m && m[3] === 'dependency-graph/sbom') {
          if (entry.limit) {
            await fulfill(params.requestId, 403, { message: 'limit' }, [
              { name: 'content-type', value: 'application/json' },
              // GitHub lets a page read these two, so the test must too
              { name: 'access-control-expose-headers', value: 'x-ratelimit-remaining, x-ratelimit-reset' },
              { name: 'x-ratelimit-remaining', value: '0' },
              { name: 'x-ratelimit-reset', value: String(Math.floor(Date.now() / 1000) + 3600) },
            ]);
            return;
          }
          if (entry.notFound) return fulfill(params.requestId, 404, { message: 'not found' });
          return fulfill(params.requestId, 200, sbomBody(entry.sbom || []));
        }
        // any other github ask (tree, commits): 404 for a missing repo, empty tree otherwise
        if (entry.notFound) return fulfill(params.requestId, 404, { message: 'not found' });
        return fulfill(params.requestId, 200, { tree: [] });
      }
      if (host === 'api.osv.dev') {
        if (url.pathname === '/v1/querybatch') {
          let body = {};
          try {
            body = JSON.parse(req.postData || '{}');
          } catch {
            body = {};
          }
          const queries = Array.isArray(body.queries) ? body.queries : [];
          const results = queries.map((q) => {
            const pkg = q && q.package ? q.package : {};
            const key = (pkg.ecosystem || '') + '|' + (pkg.name || '') + '|' + (q.version || '');
            const ids = services.vulns[key] || [];
            return { vulns: ids.map((id) => ({ id })) };
          });
          return fulfill(params.requestId, 200, { results });
        }
        const id = decodeURIComponent(url.pathname.slice('/v1/vulns/'.length));
        const adv = services.advisories[id];
        if (adv) return fulfill(params.requestId, 200, Object.assign({ id }, adv));
        return fulfill(params.requestId, 404, { message: 'no such advisory' });
      }
      // raw.githubusercontent.com: a package file, empty for the tests
      return fulfill(params.requestId, 404, { message: 'not found' });
    } catch (err) {
      try {
        await page.send('Fetch.failRequest', { requestId: params.requestId, errorReason: 'Failed' });
      } catch {
        // already gone
      }
    }
  });
}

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
