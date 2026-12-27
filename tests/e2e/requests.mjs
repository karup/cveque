// The request proof: a browser check that records every
// request the page and its worker make while it goes through all views, and
// says what is allowed. It starts its own dev server with the request log on
// (CVEQUE_DEV_RECORD=1), so the worker's asks of /data/ are recorded too, and
// it reads the log at /__recorded.
//
//   node tests/e2e/requests.mjs
//
// Allowed: GET, the site's own files, and /data/ names of index.json, no query
// except the worker's own ?base=. Nothing typed may stand in an address or a
// body. At the end the check puts one POST back (the old server call) and shows
// that the very same rule now refuses it.
import { spawn } from 'node:child_process';
import { writeFileSync, mkdtempSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { open, sleep, findChrome } from './cdp.mjs';
import { answerRepos } from './helpers.mjs';

// the three hosts the repo ask may reach; any other host fails
const REPO_HOSTS = ['api.github.com', 'raw.githubusercontent.com', 'api.osv.dev'];

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
let failures = 0;
function check(name, got, detail = '') {
  // an expression that threw comes back as a text "ERR ...": no "yes"
  const ok = got && !(typeof got === 'string' && got.startsWith('ERR '));
  console.log((ok ? 'PASS ' : 'FAIL ') + name + (detail ? ' - ' + detail : ''));
  if (!ok) failures += 1;
}

const chrome = findChrome();
if (!chrome) {
  console.error('No Chrome found. Set CHROME_PATH or install Chrome.');
  process.exit(1);
}

const port = 8950 + Math.floor(Math.random() * 40);
const child = spawn(process.execPath, [path.join(REPO, 'dev.mjs'), '--mock', '--port=' + port], {
  stdio: 'ignore',
  env: { ...process.env, CVEQUE_DEV_RECORD: '1', CVEQUE_EXPORT: '' },
});
let base = null;
for (let i = 0; i < 60; i++) {
  try {
    const res = await fetch('http://127.0.0.1:' + port + '/data/index.json');
    if (res.ok) {
      base = 'http://127.0.0.1:' + port;
      break;
    }
  } catch {
    // not up yet
  }
  await sleep(120);
}
if (!base) {
  child.kill();
  throw new Error('dev server did not start on port ' + port);
}

// The names the set holds: index.json and every file it names. A /data/ ask
// outside this list is an address that holds something it should not.
const index = await (await fetch(base + '/data/index.json')).json();
const allowedData = new Set(['index.json', ...Object.keys(index.files)]);

// The rule: every ask is a GET of a site file or of a name of the set, with no
// query but the worker's own ?base=. Returns the list of refusals.
function refusals(requests) {
  const bad = [];
  for (const r of requests) {
    if (r.method !== 'GET' && r.method !== 'HEAD') {
      bad.push(r.method + ' ' + r.url);
      continue;
    }
    const u = new URL(r.url, 'http://127.0.0.1');
    const pathname = u.pathname;
    if (pathname.startsWith('/data/')) {
      const name = decodeURIComponent(pathname.slice('/data/'.length));
      if (!allowedData.has(name)) bad.push('a data ask that is not a name of the set: ' + name);
      if (u.search) bad.push('a data ask with a query: ' + r.url);
    } else if (pathname.startsWith('/api/') || pathname === '/api') {
      bad.push('a call to a server that is not there: ' + r.url);
    } else if (u.search && pathname !== '/local/worker.js') {
      bad.push('a query where there should be none: ' + r.url);
    }
  }
  return bad;
}

// The words the tour types: a CVE id, a product, a version, a search text. None
// of them may stand in an address.
const typed = ['CVE-2021-44228', 'CVE-2024-3094', 'nginx', '9.0.1', 'waf', 'apache:log4j'];
function typedInAddresses(requests) {
  const bad = [];
  for (const r of requests) {
    for (const word of typed) {
      if (r.url.includes(word) || r.url.includes(encodeURIComponent(word))) {
        bad.push('the address holds a typed word: ' + r.url);
        break;
      }
    }
  }
  return bad;
}

// A step of the tour that did not happen proves nothing, so it fails.
async function happened(name, test) {
  let ok = false;
  for (let i = 0; i < 80 && !ok; i++) {
    ok = !!(await test());
    if (!ok) await sleep(150);
  }
  check('the tour: ' + name, ok);
}

async function main() {
  const dir = mkdtempSync(path.join(os.tmpdir(), 'cpv-req-'));
  const report = path.join(dir, 'scan.txt');
  const viewFile = path.join(dir, 'view.json');
  const envFile = path.join(dir, 'env-repos.json');
  writeFileSync(viewFile, JSON.stringify({ format: 'cveque-view', version: 1, view: 'list', options: {}, cves: ['CVE-2024-3094'] }), 'utf8');
  writeFileSync(report, 'CVE-2021-44228\nCVE-2024-3094\nCVE-2019-0708\n', 'utf8');
  // a saved environment with two repo systems, both "not checked yet"
  writeFileSync(
    envFile,
    JSON.stringify({
      format: 'cveque-environment',
      version: 1,
      systems: [
        { id: 't1', kind: 'internet', name: 'Internet', version: null, products: null, tags: null, uses: ['t2', 't3'] },
        { id: 't2', kind: 'webapp', name: 'alpha', version: null, products: null, tags: null, uses: [], repo: { owner: 'a', name: 'alpha', ref: null } },
        { id: 't3', kind: 'webapp', name: 'delta', version: null, products: null, tags: null, uses: [], repo: { owner: 'd', name: 'delta', ref: null } },
      ],
    }),
    'utf8'
  );

  const page = await open(base + '/#list');
  try {
    // --- the compare world: hide a product, so the log holds the tour of it --
    await page.ev(`window.location.hash = '#compare'`);
    await happened('the compare has world rows', async () => await page.ev(`document.querySelectorAll('#cmp-list .cmp-row').length > 0`));
    await page.ev(`document.querySelector('#cmp-list .cmp-row').click()`);
    await happened('the detail of a world CVE opens', async () => await page.ev(`document.querySelector('#cve-panel .cp-foot button') !== null`));
    const hideIdx = await page.ev(
      `[...document.querySelectorAll('#cve-panel .cp-foot button')].findIndex((b) => b.textContent.includes("I don't have"))`
    );
    check('the tour: the panel offers the hide', hideIdx >= 0);
    await page.ev(`document.querySelectorAll('#cve-panel .cp-foot button')[${hideIdx}].click()`);
    await sleep(400);
    await page.ev(`window.location.hash = '#list'`);
    await happened('the list view is back', async () => await page.ev(`!document.getElementById('start-screen').hidden || !document.getElementById('results-screen').hidden`));

    // --- the list: paste a list, open a file, open a CVE, export -----------
    await page.ev(`(() => { const i = document.getElementById('cve-text'); i.value = 'CVE-2021-44228\\nCVE-2024-3094\\nCVE-2019-0708\\nCVE-2023-4863'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await page.ev(`document.getElementById('rank-btn').click()`);
    await happened('the pasted list is ranked', async () => await page.ev(`document.querySelectorAll('#table-body tr.row').length > 0`));
    await page.file('#file-input', report);
    await happened('the file is read', async () => (await page.ev(`document.getElementById('file-note').textContent`)).includes('scan.txt'));
    await sleep(400);
    await page.ev(`document.querySelector('#table-body .x').click()`);
    await happened('the detail of a CVE opens', async () => await page.ev(`document.querySelector('#cve-panel .cp-facts') !== null`));
    await page.ev(`document.querySelector('.cp-close').click()`);
    await sleep(400);
    await page.ev(`document.getElementById('export-btn').click()`);
    await sleep(200);
    await page.ev(`document.getElementById('export-csv').click()`);
    await sleep(300);

    // --- the environment: the example, an add with a version, a search -----
    await page.ev(`window.location.hash = '#environment'`);
    await happened('the environment opens', async () => await page.ev(`!document.getElementById('env-empty').hidden`));
    await page.ev(`document.getElementById('empty-example').click()`);
    await happened('the example is drawn', async () => await page.ev(`document.querySelectorAll('#run-list .sys').length > 0`));
    await sleep(600);
    // add a system through the add box of the lists, with a version of its own
    await page.ev(`document.getElementById('form-lists').click()`);
    await happened('the lists open', async () => await page.ev(`!!document.getElementById('add-q').offsetParent`));
    await page.ev(`(() => { const i = document.getElementById('add-q'); i.focus(); i.value = 'nginx'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await happened('the product search answers', async () => await page.ev(`document.querySelectorAll('#add-listbox [role=option]').length > 0`));
    const before = await page.ev(`document.querySelectorAll('#run-list .sys').length`);
    await page.key('Enter');
    await happened('the product joins the environment', async () => (await page.ev(`document.querySelectorAll('#run-list .sys').length`)) > before);
    await sleep(600);
    // set its version
    const versionSet = await page.ev(`(() => { const rows = [...document.querySelectorAll('#run-list .sys')]; const r = rows.find((x) => /nginx/i.test(x.textContent)); if (!r) return false; const i = r.querySelector('.sys-ver input'); if (!i) return false; { i.value = '9.0.1'; i.dispatchEvent(new Event('change', { bubbles: true })); } return true; })()`);
    check('the tour: a version is typed', versionSet === true);
    await sleep(800);
    // a product search in the dock of the drawing
    await page.ev(`document.getElementById('form-lists').previousElementSibling.click()`);
    await happened('the drawing is back', async () => await page.ev(`!!document.querySelector('.dock-q') && !!document.querySelector('.dock-q').offsetParent`));
    const dockSearch = await page.ev(`(() => { const i = document.querySelector('.dock-q'); if (!i) return false; { i.value = 'waf'; i.dispatchEvent(new Event('input', { bubbles: true })); } return true; })()`);
    check('the tour: a search is typed in the dock', dockSearch === true);
    await sleep(600);

    // --- the compare --------------------------------------------------------
    await page.ev(`window.location.hash = '#compare'`);
    await happened('the compare has rows', async () => await page.ev(`document.querySelectorAll('#cmp-list .cmp-row').length > 0`));
    await sleep(400);

    // --- read the log and judge it ----------------------------------------
    const log = await (await fetch(base + '/__recorded')).json();
    const requests = log.requests;
    const dataAsks = requests.filter((r) => new URL(r.url, 'http://x').pathname.startsWith('/data/'));
    console.log('the tour made ' + requests.length + ' asks, ' + dataAsks.length + ' of them of the data');
    const badRule = refusals(requests);
    const badTyped = typedInAddresses(requests);
    check('every ask is allowed (GET, site files, names of the set)', badRule.length === 0, badRule.slice(0, 5).join(' | '));
    check('no typed word stands in an address', badTyped.length === 0, badTyped.slice(0, 3).join(' | '));
    // the list: its product and its key never stand in an address
    const hidden = await page.ev(`(() => { try { return JSON.parse(localStorage.getItem('cveque-not-mine') || '[]'); } catch { return []; } })()`);
    check('the tour hid a product', Array.isArray(hidden) && hidden.length > 0, JSON.stringify(hidden));
    const hiddenNames = (Array.isArray(hidden) ? hidden : [])
      .flatMap((e) => [e && e.name, e && e.product])
      .filter(Boolean);
    const badHidden = requests.filter(
      (r) => hiddenNames.some((n) => r.url.includes(n) || r.url.includes(encodeURIComponent(n))) || r.url.includes('cveque-not-mine')
    );
    check('the hidden product never stands in an address', badHidden.length === 0, badHidden.slice(0, 3).map((r) => r.url).join(' | '));
    // the page's own asks, as the browser saw them: none goes to another host
    const away = page.requests.map((r) => r.url).filter((u) => /^(https?|wss?):/.test(u) && !u.startsWith(base + '/'));
    check('no ask goes to another address', page.requests.length > 0 && away.length === 0, away.slice(0, 3).join(' | '));
    const consoleBad = page.log.filter((l) => l.startsWith('EXC') || l.startsWith('error'));
    check('no console errors on the tour', consoleBad.length === 0, consoleBad.join(' | '));

    // --- the repos: nothing leaves before the press, then only the three ---
    await answerRepos(page, { delayMs: 0 });
    const repoAsks = [];
    page.on('Fetch.requestPaused', (params) => {
      repoAsks.push({ url: params.request.url, method: params.request.method, headers: params.request.headers || {}, postData: params.request.postData || '' });
    });
    const awayBefore = () => page.requests.filter((r) => !r.url.startsWith(base + '/')).map((r) => r.url);
    const away0 = awayBefore();
    // type repos and a CVE id, then open a saved view: nothing may go out yet
    await page.ev(`(() => { const i = document.getElementById('cve-text'); i.value = 'a/alpha\\nCVE-2021-44228'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await sleep(300);
    await page.file('#file-input', viewFile);
    await happened('the saved view is read', async () => await page.ev(`document.getElementById('view-ask') !== null`));
    await page.ev(`(() => { const b = [...document.querySelectorAll('#view-ask .btn')].find((x) => x.textContent === 'Replace'); if (b) b.click(); })()`);
    await happened('the saved view is opened', async () => await page.ev(`document.getElementById('cve-text').value === 'CVE-2024-3094'`));
    await sleep(300);
    const away1 = awayBefore();
    check('nothing goes to another host before the press', away0.length === 0 && away1.length === 0, away1.join(' | '));
    // the repos again (the saved view replaced the box), then the press
    await page.ev(`(() => { const i = document.getElementById('cve-text'); i.value = 'a/alpha\\nCVE-2021-44228'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await sleep(300);
    // the options of each ask, as the page hands them to the browser
    await page.ev(`(() => { const real = window.fetch; window.__asks = []; window.fetch = (u, i) => { if (/^https:/.test(String(u))) window.__asks.push([String(u), i && i.credentials, i && i.referrerPolicy]); return real(u, i); }; })()`);
    await page.ev(`document.getElementById('rank-btn').click()`);
    await happened('the repo check finishes', async () => await page.ev(`!document.getElementById('results-screen').hidden && document.querySelectorAll('#table-body tr.row').length === 2`));
    const away2 = awayBefore();
    const strange = away2.filter((u) => !REPO_HOSTS.includes(new URL(u).hostname));
    check('after the press only the three hosts are asked', away2.length > 0 && strange.length === 0, strange.join(' | '));
    const expected = [
      'GET https://api.github.com/repos/a/alpha/dependency-graph/sbom ',
      'GET https://api.github.com/repos/a/alpha/git/trees/HEAD?recursive=1 ',
      'POST https://api.osv.dev/v1/querybatch {"queries":[{"package":{"name":"one","ecosystem":"npm"},"version":"1.0.0"}]}',
      'GET https://api.osv.dev/v1/vulns/GHSA-test-one ',
      'GET https://api.osv.dev/v1/vulns/GHSA-test-two ',
    ];
    const sent = repoAsks.filter((r) => r.method !== 'OPTIONS').map((r) => r.method + ' ' + r.url + ' ' + r.postData);
    check('exactly the expected asks go out, with the expected bodies', sent.slice().sort().join('\n') === expected.slice().sort().join('\n'), sent.join(' | '));
    const leak = repoAsks.filter((r) => typed.some((w) => r.url.includes(w) || r.url.includes(encodeURIComponent(w)) || r.postData.includes(w)));
    check('no typed word, CVE id or search stands in an ask', leak.length === 0, leak.slice(0, 3).map((r) => r.url).join(' | '));
    const named = repoAsks.filter((r) => Object.keys(r.headers).some((k) => /^(cookie|referer|authorization)$/i.test(k)));
    check('the asks carry no cookie, no referrer and no key', named.length === 0, JSON.stringify(named.slice(0, 1)));
    const asks = await page.ev(`window.__asks`);
    check('every ask leaves out cookies and the referrer', asks.length === expected.length && asks.every((a) => a[1] === 'omit' && a[2] === 'no-referrer'), JSON.stringify(asks));

    // --- the environment: a saved drawing with two repos from a file; the
    // press on the card's "Check" is the only ask, and "Add to your repos"
    // on the results of the list asks nobody -------------------------------
    const envAway0 = awayBefore();
    await page.ev(`window.location.hash = '#environment'`);
    await page.file('#env-file-input', envFile);
    await happened('the file of two repos is read', async () => (await page.ev(`document.querySelectorAll('.tile').length`)) === 3);
    await sleep(400);
    const envAway1 = awayBefore();
    check('opening the file asks nobody', envAway1.length === envAway0.length, envAway1.slice(envAway0.length).join(' | '));
    // the options of each ask of the card's press, as the page hands them on
    await page.ev(`window.__asks.length = 0`);
    await page.ev(`document.querySelector('.tile[data-id="t2"]').click()`);
    await happened('the card of the repo opens', async () => await page.ev(`!document.getElementById('map-card').hidden`));
    await page.ev(`document.querySelector('[data-focus-key="check-t2"]').click()`);
    await happened('the check of the card finishes', async () => (await page.ev(`document.getElementById('map-card').textContent`)).includes('Checked today,'));
    const envAway2 = awayBefore();
    const envStrange = envAway2.filter((u) => !REPO_HOSTS.includes(new URL(u).hostname));
    check('the card press asks only the three hosts', envAway2.length > envAway1.length && envStrange.length === 0, envStrange.join(' | '));
    const envAsks = await page.ev(`window.__asks`);
    check('the card press leaves out cookies and the referrer', envAsks.length > 0 && envAsks.every((a) => a[1] === 'omit' && a[2] === 'no-referrer'), JSON.stringify(envAsks));
    // back to the results of the list: "Add to your repos" renews a/alpha and asks nobody
    await page.ev(`window.location.hash = '#list'`);
    await happened('the results of the list are back', async () => await page.ev(`!document.getElementById('results-screen').hidden`));
    const envAway3 = awayBefore();
    await page.ev(`(() => { const b = [...document.querySelectorAll('.repos-top button')].find((x) => x.textContent === 'Add to your repos'); b.click(); })()`);
    await happened(
      'the repo of the results is renewed in the environment',
      async () => (await page.ev(`document.getElementById('cpv-toast') ? document.getElementById('cpv-toast').textContent : ''`)).includes('repo renewed')
    );
    const envAway4 = awayBefore();
    check('adding to your repos asks nobody', envAway4.length === envAway3.length, envAway4.slice(envAway3.length).join(' | '));

    // --- the list of the top bar: the button adds, and only its Check asks --
    const listAway0 = awayBefore();
    await page.ev(`window.location.hash = '#environment'`);
    await happened('the environment is back', async () => await page.ev(`document.body.dataset.view === 'environment'`));
    await page.ev(`document.getElementById('git-repos-btn').click()`);
    await happened('the list of the top bar opens', async () => await page.ev(`document.getElementById('git-repos-pop').matches(':popover-open')`));
    // a repo line typed in the field: nothing may go out before the press
    await page.ev(`(() => { const i = document.querySelector('[data-focus-key="git-field"]'); i.value = 'j/juice'; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await sleep(300);
    await page.ev(`document.querySelector('[data-focus-key="git-add"]').click()`);
    await happened('the repo joins the list', async () => await page.ev(`document.querySelectorAll('#git-repos-pop .git-row').length === 3`));
    const listAway1 = awayBefore();
    check('adding to the list asks nobody', listAway1.length === listAway0.length, listAway1.slice(listAway0.length).join(' | '));
    // the press on the list's Check: only the three hosts, without cookies or referrer
    await page.ev(`window.__asks.length = 0`);
    await page.ev(`document.querySelector('[data-focus-key="git-check"]').click()`);
    await happened('the check of the list finishes', async () => await page.ev(`[...document.querySelectorAll('#git-repos-pop .git-row')].some((li) => li.textContent.includes('1 CVE'))`));
    const listAway2 = awayBefore();
    const listStrange = listAway2.filter((u) => !REPO_HOSTS.includes(new URL(u).hostname));
    check('the list check asks only the three hosts', listAway2.length > listAway1.length && listStrange.length === 0, listStrange.join(' | '));
    const listAsks = await page.ev(`window.__asks`);
    check('the list check leaves out cookies and the referrer', listAsks.length > 0 && listAsks.every((a) => a[1] === 'omit' && a[2] === 'no-referrer'), JSON.stringify(listAsks));
    const listSent = repoAsks.filter((r) => r.method !== 'OPTIONS').map((r) => r.method + ' ' + r.url);
    check('the list check asks the repo it names', listSent.some((u) => u.includes('api.github.com/repos/j/juice/')), listSent.slice(-4).join(' | '));
    // "Show their CVEs": the session holds the answers, so the results show at once
    const listAway3 = awayBefore();
    await page.ev(`(() => { const i = document.getElementById('cve-text'); i.value = ''; i.dispatchEvent(new Event('input', { bubbles: true })); })()`);
    await page.ev(`document.querySelector('[data-focus-key="git-show"]').click()`);
    await happened(
      'the results of the list show the CVEs of the repos at once',
      async () => await page.ev(`!document.getElementById('results-screen').hidden && document.querySelectorAll('#table-body tr.row').length === 3 && document.getElementById('cve-text').value === 'a/alpha\\nj/juice'`)
    );
    const listAway4 = awayBefore();
    check('showing the CVEs asks nobody', listAway4.length === listAway3.length, listAway4.slice(listAway3.length).join(' | '));
    await sleep(800);

    // --- put one POST back and show the rule refuses it --------------------
    await page.ev(`fetch('/api/v1/score', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ cves: ['CVE-2021-44228'] }) }).catch(() => {})`);
    await sleep(500);
    const log2 = await (await fetch(base + '/__recorded')).json();
    const badAfter = refusals(log2.requests);
    check(
      'the rule refuses a POST put back',
      badAfter.length > 0 && badAfter.some((b) => /POST/.test(b)),
      badAfter.slice(0, 3).join(' | ')
    );
  } finally {
    page.close();
    child.kill();
  }

  console.log(failures === 0 ? 'requests: all checks passed' : 'requests: ' + failures + ' check(s) failed');
  process.exit(failures === 0 ? 0 : 1);
}

main();
