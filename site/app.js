// DOM code for the CVE prioritizer page. Data reaches the screen through
// textContent, createElement or canvas only: no markup strings, no inline
// handlers, no style attributes in the source.
// Priority and reason always come from the data, worked out in the local
// worker (site/local.js); nothing here invents one and nothing is sent out.

import { createLocalApi } from './local.js';
import { LOAD_FAILED_LINE } from './local/errors.js';
import { startLoadBar } from './load-bar.js';
import { toast, exploitTag, hasExploitTag, leadsTag, hasLeadsTag, el, svgEl, fmtDate, makeAnnouncer, glyph as domGlyph } from './env-page/dom.js';
import { rowProductName, prettyName } from './env-page/names.js';
import { startEnvPage } from './env-page/page.js';
import { startLatestPage } from './latest/page.js';
import { startComparePage } from './compare/page.js';
import { createCvePanel, partLine, focusNextAfter } from './cve-panel.js';
import { openWorldCve } from './env-page/about.js';
import { parseHash, pct } from './latest/model.js';
import { INTERNET, withInternet } from './env/graph.js';
import { readStored, writeStored } from './keys.js';
import { createNotMine, hideText, rowBelongs, hiddenSentence } from './env/not-mine.js';
import { PRIVACY_NOTE } from './privacy.js';
import { COUNTER_NOTE, counterOf, countVisit } from './counter.js';
import { toFile, fromFile, environmentFileName } from './env/files.js';
import { buildViewFile, readViewFile, isViewFile, viewFileName } from './viewfile.js';
import { viewLimitsOf, limitsDiffer, limitsLine, askQuestion } from './view-limits.js';
import { staleNotice, dateLine } from './stale.js';
import { tableText } from './table-text.js';
import { findingsTable } from './export.js';
import { startRepoPage, startRepoResults, rankCves, typedCves, noIdsNote } from './repos/page.js';
import { startRepoList } from './repos/list.js';
import {
  headlineRepo,
  isChecked,
  isClean,
  orderPackages,
  packageCell,
  packageHay,
  packagesChecked,
  repoByKey,
  repoExportCells,
  repoModel,
  repoNameText,
  repoPartLines,
  summaryLine,
  githubListHolds,
} from './repos/results.js';
import { cvesOf, mergeRepos } from './repos/fix.js';
import { readRepoLines } from './repos/address.js';
import {
  productAsks,
  withProducts,
  tagExampleOf,
  productRowText,
  handOf,
  urgentHand,
  handParts,
  waitingText,
  productExportLines,
} from './repos/product.js';
import { keysOf, resultKey } from './env-page/repo.js';
import {
  extractCves,
  createCveScanner,
  sortResults,
  filterResults,
  toCsv,
  csvCell,
  createScoreGate,
  findMalformed,
  detectEncoding,
  mostUrgentWithin,
  vendorCell,
  sentenceCase,
  listWithMore,
  firstDirection,
  finishSentence,
  malformedInChunk,
  epssPosition,
  fmtInt,
  priorityText,
  looksLikePackageList,
  PACKAGE_LIST_NOTE,
  PRIORITY_ORDER,
} from './logic.js';

// The page talks to the local worker, never to a server: the data files of
// /data/ are read in the worker (site/local.js). Nothing the person types or
// runs leaves the browser.
const api = createLocalApi({ baseUrl: 'data/' });
// the one load of the visit shows itself while it runs (site/load-bar.js)
const loadBar = startLoadBar({ api });
// the pages that hold state of their own: the drawing, the first page and
// the compare
let envPage = null;
let latestPage = null;
let comparePage = null;
let repoPage = null;
// the list of the top bar: "+ Git repos", one place for the repos of the
// drawing, from every page (site/repos/list.js)
let repoList = null;
// the results panel of the repo check and the model of the last answer
let repoResults = null;
let repoModelNow = null;
// the product lookup of the last answer: the controller while it runs, the
// run token (a late answer only stands when it is the newest), and whether
// the page is held for it
let productLookup = null;
let productSeq = 0;
let productHeld = false;
// what a CVE is, in one panel for every view
const cvePanel = createCvePanel({ api });
// The list of the products a person does not have: its own key in
// this browser, never in a request and never in the address. Every view asks
// it; the ids of an entity product come from the environment data, so all of
// them count. The page redraws the views when the list changes, also after
// the storage event of another tab.
// The ids of one entity product, as the environment data knows them: one map
// of id to the cpe list of its product, built once per environment object and
// kept until that object changes, so a split over a full list and a year of
// rows does not walk every product per row.
let idsMap = null;
let idsMapFor = null;
function entityIds(id) {
  const st = envPage && envPage.store ? envPage.store.state : null;
  const env = st && st.environment;
  if (!env) return null;
  if (idsMapFor !== env) {
    idsMapFor = env;
    idsMap = new Map();
    for (const product of env.products || []) {
      for (const cpe of product.cpe || []) idsMap.set(cpe, product.cpe);
    }
  }
  return idsMap.get(id) || null;
}
const notMine = createNotMine({
  storage: window.localStorage,
  idsOf: entityIds,
  win: window, // a change in another tab of this browser
  onChange: () => redrawForNotMine(),
});
function redrawForNotMine() {
  if (envPage) envPage.render();
  if (latestPage) latestPage.redraw();
  if (comparePage && envPage) comparePage.render(envPage.store.state);
}
const $ = (id) => document.getElementById(id);

const SAMPLE = [
  'CVE-2021-44228',
  'CVE-2024-3094',
  'CVE-2023-4863',
  'CVE-2020-1472',
  'CVE-2019-0708',
  'CVE-2023-38545',
  'CVE-2014-0160',
  'CVE-2022-0001',
  'CVE-1999-0001',
];
const GROUP_TEXT = {
  'P1+': ['Attacked now', 'Attackers use it. Fix these first.'],
  P1: ['Severe and likely', 'Next in line.'],
  P2: ['Severe, not likely', 'Plan a normal patch cycle.'],
  P3: ['Likely, less severe', 'Watch, and patch when you can.'],
  P4: ['Can wait', 'Below both of your limits.'],
  Unscored: ['Not rated yet', 'Not enough data to rank.'],
};
// The title of each view: the name of the view and the product, so a tab or a
// history entry says which view it is. The first page is the product itself.
const VIEW_TITLES = {
  latest: 'CVEQue',
  environment: 'Your environment - CVEQue',
  compare: 'Compare - CVEQue',
  list: 'Your list - CVEQue',
  how: 'How this works - CVEQue',
};
const PAGE_SIZE = 100;
const MAX_FILE_BYTES = 200 * 1024 * 1024;
const SLICE_BYTES = 8 * 1024 * 1024;
const SETTINGS_KEY = 'cveque-thresholds';

const state = {
  meta: null,
  rows: [],
  invalid: [],
  summary: null,
  thresholds: { cvss_threshold: 6.0, epss_threshold: 0.2 },
  // the person's own limits: what the storage holds, or the defaults. A view
  // file may bring limits of its own; they stand beside these and are never
  // saved over them.
  ownThresholds: { cvss_threshold: 6.0, epss_threshold: 0.2 },
  groups: new Set(),
  text: '',
  sort: { column: 'priority', direction: 'asc' },
  page: 0,
  rescoring: false,
  sourceLabel: null,
  malformed: [],
  fileNote: '',
  thresholdSnapshot: null,
  retry: null,
  // the answer of the last repo check, or null: the repos and their CVEs go
  // to the ranking beside the ids of the box until a hand edit clears it
  repoCheck: null,
  // the key of the repo whose CVEs the table shows alone, or null for all
  repoKey: null,
};

// Another text in the box (a sample, a file, an opened view) ends the last repo
// check and a running one: their CVEs do not belong to the new text.
function clearRepoCheck() {
  dropProductLookup();
  state.repoCheck = null;
  endRepoPanel();
  if (repoPage) repoPage.reset();
}

// The products the environment data names, for the repos that are products.
// null while the environment is not there: then no repo is read as a product.
function dataProducts() {
  const st = envPage && envPage.store ? envPage.store.state : null;
  const env = st && st.environment;
  return env && Array.isArray(env.products) ? env.products : null;
}

// The page is let go after a product lookup ended or was dropped.
function releaseProductHold() {
  if (!productHeld) return;
  productHeld = false;
  if (repoPage) repoPage.release();
}

// Drop a running product lookup: its answer belongs to the old text, and the
// page is let go. The run token makes a late answer say nothing.
function dropProductLookup() {
  productSeq += 1;
  if (productLookup) {
    const controller = productLookup;
    productLookup = null;
    controller.abort();
  }
  releaseProductHold();
}

// The words of the progress while the product lookup runs: "Reading our own
// data for php/php-src…", as the check line names the repos it asks for.
function lookupText(check, asks) {
  const keys = new Set(asks.map((a) => a.ref));
  const names = check.repos.filter((r) => keys.has(r.key)).map((r) => r.owner + '/' + r.name);
  const who = names.length === 1 ? names[0] : fmtInt(names.length) + ' repos';
  return 'Reading our own data for ' + who + '…';
}

// The panel of the repos ends with its answer: the rows go and the chart of
// today stands alone, as before any repo check.
function endRepoPanel() {
  state.repoKey = null;
  repoModelNow = null;
  if (repoResults) repoResults.show(false);
}

// --- the packages of a repo check -------------------------------------
//
// The packages of every CVE of the last answer, worked out once per answer
// and not per key press: the rows of each CVE, the search text the filter
// reads, and the cells of the table. The cells follow the pressed repo alone.
let repoTables = null;

function repoTablesFor() {
  const check = state.repoCheck;
  if (!check) return null;
  if (!repoTables || repoTables.check !== check || repoTables.rows !== state.rows) {
    const byKey = repoByKey(check.repos);
    const byCve = new Map();
    for (const [cve, rows] of mergeRepos(check.repos, check.advisories)) {
      byCve.set(cve, { rows, hay: packageHay(rows, byKey) });
    }
    repoTables = { check, rows: state.rows, byKey, byCve, cells: null, cellsFor: undefined };
  }
  if (repoTables.cellsFor !== state.repoKey) {
    const cells = new Map();
    for (const [cve, info] of repoTables.byCve) {
      cells.set(cve, packageCell(info.rows, repoTables.byKey, state.repoKey));
    }
    repoTables.cells = cells;
    repoTables.cellsFor = state.repoKey;
  }
  return repoTables;
}

// The cells of one CVE row for the exports, or null in no mode.
function repoCellsOf(tables, row) {
  const info = tables ? tables.byCve.get(row.cve) : null;
  return info ? repoExportCells(info.rows, tables.byKey) : null;
}

// One list of cells as a single text, for the CSV and the "Copy as text".
function joinCells(list) {
  return list.map((x) => (x == null ? '' : String(x))).join('; ');
}

// The four columns the repo mode adds to the exports of the list, or null in
// the other modes. Every cell goes through the guard of the CSV cell.
const REPO_EXPORT_COLUMNS = ['Package', 'Version', 'Fixed in', 'Repos'];

function repoExtra() {
  const tables = repoTablesFor();
  if (!tables) return null;
  return {
    header: REPO_EXPORT_COLUMNS,
    cellsOf: (row) => {
      const cells = repoCellsOf(tables, row);
      if (!cells) return ['', '', '', ''];
      return [
        joinCells(cells.packages),
        joinCells(cells.versions),
        joinCells(cells.fixed),
        joinCells(cells.repos),
      ];
    },
  };
}

// --- small helpers ---------------------------------------------------

// The one live region of the page, said through the one announcer.
const announce = makeAnnouncer($('status')).say;

// The glyph of one priority: the one shape table of dom.js. "Unscored" wears
// the dashed ring, the sign of the counter it stands for; the priorities map
// to their lower-case kind; anything else falls to dom.js's plain circle.
function glyph(priority) {
  if (priority === 'P1+') return domGlyph('p1x');
  if (priority === 'Unscored') return domGlyph('none');
  return domGlyph(String(priority || '').toLowerCase());
}

function chevron() {
  const svg = svgEl('svg', {
    viewBox: '0 0 16 16',
    fill: 'none',
    stroke: 'currentColor',
    'stroke-width': 2,
    'aria-hidden': 'true',
  });
  svg.append(svgEl('path', { d: 'm6 3 5 5-5 5' }));
  return svg;
}

function readSettings() {
  try {
    const raw = readStored(window.localStorage, SETTINGS_KEY);
    if (raw) {
      const saved = JSON.parse(raw);
      if (typeof saved.cvss_threshold === 'number' && saved.cvss_threshold >= 0 && saved.cvss_threshold <= 10) {
        state.thresholds.cvss_threshold = saved.cvss_threshold;
      }
      if (typeof saved.epss_threshold === 'number' && saved.epss_threshold >= 0 && saved.epss_threshold <= 1) {
        state.thresholds.epss_threshold = saved.epss_threshold;
      }
      // a saved cvss_version (an old setting, 2, 3 or 4) is ignored, not an
      // error: the files hold one selection per CVE and the page uses it.
    }
  } catch {
    // private mode or corrupt value: defaults stand
  }
  // the person's own limits are what the storage holds, the defaults when it
  // holds nothing: a view's own limits are compared against these
  // and never written over them
  state.ownThresholds = { ...state.thresholds };
}

function writeSettings() {
  writeStored(window.localStorage, SETTINGS_KEY, JSON.stringify(state.thresholds));
}

// --- banners and states ----------------------------------------------

// The notice about old data is a state, not a message: it stands
// while the data of the visit is old (state.meta.stale). A message (an error,
// "Ranking …") may stand in front of it; when that message goes, the notice
// stands again. A new boot() with fresh data takes it away. The words are the
// pure ones of site/stale.js; the day is app.js's fmtDate.
let staleAlertRead = false;

function staleText() {
  return staleNotice(state.meta, fmtDate);
}

function showBanner(text, options = {}) {
  const banner = $('banner');
  $('banner-text').textContent = text;
  const retry = $('banner-retry');
  retry.hidden = !options.retry;
  state.retry = options.retry ?? null;
  // errors and stale data are the moments worth interrupting for
  if (options.alert) $('banner-text').setAttribute('role', 'alert');
  else $('banner-text').removeAttribute('role');
  banner.hidden = false;
}

// The old-data notice stands. The first time in a load it is read out
// (role="alert"); when it returns after a message it is not read again, so the
// alert is read once per load and never again each time it comes back.
function showStaleNotice() {
  const text = staleText();
  if (!text) return false;
  const first = !staleAlertRead;
  staleAlertRead = true;
  showBanner(text, { alert: first });
  return true;
}

// A message goes. The old-data notice stands again while the data is old; with
// no old data the banner goes away.
function hideBanner() {
  if (!showStaleNotice()) {
    $('banner').hidden = true;
    $('banner-retry').hidden = true;
    state.retry = null;
  }
}

// A new load clears the banner completely, and the alert of the old-data notice
// is read out once more in this load.
function clearBanner() {
  staleAlertRead = false;
  $('banner').hidden = true;
  $('banner-retry').hidden = true;
  state.retry = null;
}

// The sentence for a load of the data that failed: the one sentence of
// site/local/errors.js stands alone, and any other error of the load is told
// after its words, so the banner never says the failure twice.
function reachSentence(err) {
  const msg = (err && err.message) || '';
  if (msg === LOAD_FAILED_LINE) return msg;
  return LOAD_FAILED_LINE + (msg ? ' ' + finishSentence(msg) + '.' : '');
}

let noDataTimer = null;

async function boot() {
  // a new load clears the banner completely: the old-data state is read again
  // from the new meta below, and its alert is read once more in this load
  clearBanner();
  clearTimeout(noDataTimer);
  let health;
  try {
    health = await api.getHealth();
  } catch (err) {
    loadBar.fail();
    showBanner(
      err && err.code === 'no_data' ? 'No snapshot loaded yet.' : reachSentence(err),
      { retry: boot, alert: true }
    );
    return;
  }
  if (health && health.status !== 'ok') {
    if (health.refreshing) {
      // the first page shows its own no_data banner with a Retry, so the
      // quiet line stays for the other views
      if (document.body.dataset.view !== 'latest') {
        showBanner('The first data download is running. Checking again in a few seconds.');
      }
      noDataTimer = window.setTimeout(boot, 5000);
    } else {
      showBanner('No data yet.', { retry: boot, alert: true });
    }
    return;
  }
  let meta;
  try {
    meta = await api.getMeta();
  } catch (err) {
    loadBar.fail();
    showBanner(reachSentence(err), { retry: boot, alert: true });
    return;
  }
  state.meta = meta;
  $('notice').textContent = meta.notice ?? '';
  // the date line says the data is old in words, so the environment and the
  // compare, which hide the banner, still tell it
  const dateText = dateLine(meta, fmtDate);
  // the date goes through the bar: while its words stand, the date waits for
  // the end (site/load-bar.js)
  loadBar.setDate(dateText);
  if (latestPage) latestPage.dated();
  const footDate = $('data-from-foot');
  if (footDate) footDate.textContent = dateText;
  // the old-data notice is a state: it stands while the data is old and
  // returns when a message goes
  if (meta.stale) showStaleNotice();
  syncThresholdControls();
  return meta;
}

// --- start screen -----------------------------------------------------

// First ten entries, then "and N more"; the count stays exact.
function listText(items) {
  const { shown, more } = listWithMore(items);
  return shown.join(', ') + (more > 0 ? ' and ' + fmtInt(more) + ' more' : '');
}

function renderNote() {
  const parts = [];
  if (state.fileNote) parts.push(state.fileNote);
  if (state.malformed.length > 0) {
    parts.push(fmtInt(state.malformed.length) + ' not recognised: ' + listText(state.malformed) + '.');
  }
  $('file-note').textContent = parts.join(' ');
}

// A file that is dropped or opened: a view file is small JSON and is
// restored; anything else is a report for the list, which tells a package
// list from a plain file without IDs when it finds no CVE IDs.
function readFile(file) {
  if (/\.json$/i.test(file.name) && file.size <= 1024 * 1024) {
    file
      .text()
      .then((text) => {
        // the file's name travels with the view, so the line under the
        // headline can name it, as for a report
        if (isViewFile(text)) askOpenView(text, file.name);
        else scanReportFile(file);
      })
      .catch(() => scanReportFile(file));
    return;
  }
  scanReportFile(file);
}

// The answer of a file that holds no CVE IDs: the message stands,
// and the old result is cleared, so no old headline stands next to the new
// message. The message lives on the start screen, so the page comes there;
// from the first page a report belongs to the list either way. The broken
// ids the file holds are still listed, so the numbers add up.
function noIdsAnswer(note, malformed) {
  state.sourceLabel = null;
  state.fileNote = note;
  state.malformed = malformed || [];
  state.rows = [];
  state.summary = null;
  state.invalid = [];
  state.page = 0;
  clearRepoCheck();
  renderAll();
  if (document.body.dataset.view === 'latest') window.location.hash = '#list';
  $('results-screen').hidden = true;
  $('start-screen').hidden = false;
  renderNote();
  announce(note);
  $('cve-text').focus();
}

function scanReportFile(file) {
  if (file.size > MAX_FILE_BYTES) {
    state.fileNote = 'That file is over 200 MB. Split it or pick a smaller report.';
    state.malformed = [];
    renderNote();
    announce(state.fileNote);
    return;
  }
  const progress = $('file-progress');
  const bar = $('file-progress-bar');
  const text = $('file-progress-text');
  progress.hidden = false;
  bar.value = 0;
  text.textContent = 'Reading ' + file.name + '…';
  const scanner = createCveScanner();
  let decoder = null;
  let readPos = 0;
  let skip = 0;
  let carry = '';
  // the head of the file, for telling a package list when no id is found
  let headText = '';
  const malformedFound = [];
  const malformedSeen = new Set();

  const step = () => {
    const slice = file.slice(readPos, Math.min(readPos + SLICE_BYTES, file.size));
    slice
      .arrayBuffer()
      .then((buffer) => {
        const bytes = new Uint8Array(buffer);
        if (decoder === null) {
          // PowerShell saves text as UTF-16 often enough to check for a mark
          const detected = detectEncoding(bytes);
          decoder = new TextDecoder(detected.encoding);
          skip = detected.offset;
        }
        const final = readPos + SLICE_BYTES >= file.size;
        const chunkText = decoder.decode(bytes.subarray(skip), { stream: !final });
        if (!headText) headText = chunkText.slice(0, 8192);
        scanner.push(chunkText, { final });
        // malformed candidates get the same carry treatment as the ids
        const chunk = malformedInChunk(carry, chunkText, { final });
        for (const candidate of chunk.candidates) {
          if (!malformedSeen.has(candidate)) {
            malformedSeen.add(candidate);
            malformedFound.push(candidate);
          }
        }
        carry = chunk.carry;
        skip = 0;
        readPos += SLICE_BYTES;
        bar.value = Math.min(100, Math.round((readPos / file.size) * 100));
        text.textContent = 'Reading ' + file.name + '… ' + bar.value + '%';
        if (readPos < file.size) window.requestAnimationFrame(step);
        else finish();
      })
      .catch((err) => {
        // permission denied, file changed under us: say so, never leave a bar
        progress.hidden = true;
        state.fileNote =
          'Could not read ' + file.name + ': ' + (err && err.message ? err.message : 'the file went away.');
        state.malformed = [];
        renderNote();
        announce(state.fileNote);
      });
  };

  const finish = () => {
    scanner.push('', { final: true });
    const ids = scanner.result();
    progress.hidden = true;
    state.malformed = malformedFound;
    if (ids.length === 0) {
      // a package list is not a report of CVEs: it gets its own answer.
      // Any other file without IDs says so, and the old result
      // is cleared, so no old headline stands next to the message
      noIdsAnswer(
        looksLikePackageList(file.name, headText)
          ? PACKAGE_LIST_NOTE
          : 'No CVE IDs found in ' + file.name + '.',
        malformedFound
      );
      return;
    }
    state.sourceLabel = file.name;
    state.fileNote =
      'Found ' +
      fmtInt(ids.length) +
      (ids.length === 1 ? ' CVE in ' : ' CVEs in ') +
      file.name +
      '.';
    $('cve-text').value = ids.join('\n');
    clearRepoCheck();
    announce(state.fileNote);
    // on the first page the report belongs to the list: go there first
    if (document.body.dataset.view === 'latest') window.location.hash = '#list';
    // a drop or an open ranks straight away, from either screen; the
    // malformed list came from the file text, not from the extracted ids
    rankCurrent({ keepMalformed: true });
  };

  window.requestAnimationFrame(step);
}

function wireStartScreen() {
  // the main button is wired in site/repos/page.js: only a press on it asks
  $('cve-text').addEventListener('input', () => {
    // hand edits are not the file's finding any more, and not the repo check
    state.fileNote = '';
    state.malformed = [];
    state.sourceLabel = null;
    state.repoCheck = null;
    dropProductLookup();
    endRepoPanel();
    renderNote();
  });
  $('sample-btn').addEventListener('click', () => {
    $('cve-text').value = SAMPLE.join('\n');
    state.sourceLabel = null;
    state.fileNote = '';
    clearRepoCheck();
    renderNote();
    rankCurrent();
  });
  $('open-file-btn').addEventListener('click', () => $('file-input').click());
  $('results-open-file-btn').addEventListener('click', () => $('file-input').click());
  $('file-input').addEventListener('change', (event) => {
    const file = event.target.files && event.target.files[0];
    if (file) readFile(file);
    event.target.value = '';
  });
  $('edit-list-btn').addEventListener('click', () => {
    $('results-screen').hidden = true;
    $('start-screen').hidden = false;
    if (repoPage) repoPage.reset();
    $('cve-text').focus();
  });

  // drop anywhere on the page
  for (const type of ['dragenter', 'dragover']) {
    document.addEventListener(type, (event) => {
      event.preventDefault();
      document.body.classList.add('dragging');
    });
  }
  for (const type of ['dragleave', 'dragend']) {
    document.addEventListener(type, () => document.body.classList.remove('dragging'));
  }
  document.addEventListener('drop', (event) => {
    event.preventDefault();
    document.body.classList.remove('dragging');
    const file = event.dataTransfer && event.dataTransfer.files && event.dataTransfer.files[0];
    if (file) readFile(file);
  });
}

function rankCurrent(options = {}) {
  const text = $('cve-text').value;
  const ids = extractCves(text);
  if (!options.keepMalformed) state.malformed = findMalformed(text);
  if (ids.length === 0) {
    // the lines that are no CVE ID and no repo are named; a pasted report or
    // a long text keeps the quiet sentence, as noIdsNote gives null for it
    if (state.malformed.length === 0) state.fileNote = noIdsNote(text) || 'No CVE IDs found in the text.';
    renderNote();
    announce($('file-note').textContent);
    $('cve-text').focus();
    return;
  }
  renderNote();
  runScore({ first: true });
}

// --- scoring ----------------------------------------------------------

const gate = createScoreGate();
let scoreController = null;
let rescoreTimer = null;

function runScore(options = {}) {
  // the CVEs of the repos of the last check, then the ids of the box, each once
  const ids = rankCves(state.repoCheck, $('cve-text').value);
  if (ids.length === 0) return;
  const seq = gate.begin();
  if (scoreController) scoreController.abort();
  scoreController = new AbortController();
  const max = (state.meta && state.meta.limits && state.meta.limits.max_cves) || 10000;
  if (options.first) {
    $('start-screen').hidden = true;
    $('results-screen').hidden = false;
  }
  state.rescoring = true;
  markDimmed();
  if (options.first) showBanner('Ranking ' + fmtInt(ids.length) + (ids.length === 1 ? ' CVE…' : ' CVEs…'));

  api
    .score(ids, { ...state.thresholds }, { maxPerRequest: max, signal: scoreController.signal })
    .then((answer) => {
      if (!gate.isCurrent(seq)) return; // a late old answer never replaces a newer one
      state.rows = answer.results;
      state.invalid = answer.invalid;
      state.summary = answer.summary;
      state.page = 0;
      state.rescoring = false;
      markDimmed();
      hideBanner();
      renderAll();
      announce(headlineText());
    })
    .catch((err) => {
      if (!gate.isCurrent(seq)) return;
      if (err && err.name === 'AbortError') return;
      state.rescoring = false;
      markDimmed();
      loadBar.fail();
      showBanner(
        'Could not rank the list' + (err && err.message ? ': ' + finishSentence(err.message) + '.' : '.'),
        { retry: () => runScore({ first: true }), alert: true }
      );
    });
}

// The results screen with no CVE at all: the clean sentence when every repo is
// ok, else "Not everything could be checked" with the reasons below. Never a
// clean word for a repo that is not ok or that has packages without a version.
// And never a calm headline while a product holds attacked CVEs to check by
// hand: the sentence of handParts stands instead.
function showNoCve(check) {
  const repos = check.repos;
  dropScoring();
  state.rows = [];
  state.invalid = [];
  state.summary = null;
  state.page = 0;
  $('start-screen').hidden = true;
  $('results-screen').hidden = false;
  renderNote();
  renderGroups();
  renderTable();
  drawPlots();
  // the panel of the repos stands beside the no-CVE sentence: its rows say
  // what was checked and what was not
  repoModelNow = modelOf(check, []);
  syncRepoPanel();
  const n = repos.length;
  const clean = repoModelNow.entries.every(isClean);
  const waiting = handWaiting();
  const h = $('headline');
  h.replaceChildren();
  if (waiting.length > 0) {
    for (const node of handHeadline(waiting[0])) h.append(node);
  } else if (clean) {
    h.append(el('span', 'h-quiet', 'No known CVEs in '));
    h.append(el('span', 'h-answer', fmtInt(n) + (n === 1 ? ' repo' : ' repos')));
  } else {
    h.append(el('span', 'h-answer', 'Not everything could be checked'));
  }
  // the sentence of the part that could be checked stands only when a package
  // of some repo was checked; when none was, the headline and the rows already
  // say what is wrong, and the sentence stays out
  const parts = [];
  if (clean) {
    parts.push(fmtInt(n) + (n === 1 ? ' repo' : ' repos') + ' checked, no CVE found.');
  } else if (repoModelNow.entries.some(packagesChecked)) {
    parts.push('No CVE was found in the part that could be checked.');
  }
  const waitingTotal = waitingMaybeTotal();
  if (waitingTotal > 0) parts.push(waitingText(waitingTotal, waitingAttacked()));
  $('subline').textContent = parts.join(' ');
  $('invalid-line').hidden = true; // the rows of the panel give the reasons
  // the quiet line of GitHub's list stands under the sub line
  syncSourceLine();
  announce($('headline').textContent);
}

// The answer of the ask: keep it, then the product lookup of the repos that
// are products, then the ranking of the CVEs of the repos and the box
// together, or the results screen with the no-CVE sentence.
function onRepoChecked(result) {
  const text = $('cve-text').value;
  const check = { repos: result.repos, advisories: result.advisories };
  state.repoCheck = check;
  state.repoKey = null;
  state.sourceLabel = null;
  state.fileNote = '';
  // a mistyped CVE id beside the repos is named, as in a list without repos
  state.malformed = findMalformed(text);
  renderNote();
  if (repoResults) repoResults.setView('repos');
  rankAfterProducts(check);
}

// The product lookup after an answer: the repos that are products go to
// api.lookup, our own data, nobody outside, and the ranking runs with the
// check that carries the product. While it runs the progress stays; the Stop
// or another text drops it. A lookup that fails must not lose the answer of
// the repos: it ranks with product.failed, and so does a lookup that was
// stopped.
async function rankAfterProducts(check) {
  let products = dataProducts();
  const store = envPage && envPage.store;
  if (!products && store && !store.state.ready) {
    // the environment is still loading: wait for it, then read the products
    try {
      await store.start();
    } catch {
      // the data failed: the repos rank as they are
    }
    // a different text came while the environment loaded: the answer is gone
    if (state.repoCheck !== check) return;
    products = dataProducts();
  }
  const asks = products ? productAsks(check.repos, products) : [];
  if (!asks.length) {
    rankCheck(check);
    return;
  }
  const mine = ++productSeq;
  const controller = new AbortController();
  productLookup = controller;
  productHeld = true;
  repoPage.hold(lookupText(check, asks), () => controller.abort());
  try {
    const answer = await api.lookup(asks, {
      facts: false,
      thresholds: { ...state.thresholds },
      signal: controller.signal,
    });
    if (mine !== productSeq || state.repoCheck !== check) return;
    productLookup = null;
    releaseProductHold();
    const enriched = withProducts(check, products, answer);
    enriched.productResults = answer && Array.isArray(answer.results) ? answer.results : null;
    state.repoCheck = enriched;
    rankCheck(enriched);
  } catch (err) {
    if (mine !== productSeq || state.repoCheck !== check) return;
    productLookup = null;
    releaseProductHold();
    if (err && err.name === 'AbortError') announce('Stopped.');
    // a failed or stopped lookup keeps the answer of the repos, with
    // product.failed on every product of it
    const failed = withProducts(check, products, null);
    state.repoCheck = failed;
    rankCheck(failed);
  }
}

// The ranking of a check: the CVEs of the repos and the ids of the box, or
// the results screen with the no-CVE sentence.
function rankCheck(check) {
  if (rankCves(check, $('cve-text').value).length > 0) runScore({ first: true });
  else showNoCve(check);
}

// The model of the last check: the rows of site/repos/results.js, with the
// product line and the urgent CVEs to check by hand of every repo that is a
// product. The priorities of the waiting CVEs come from the answer of the
// lookup, which the check keeps as productResults.
function modelOf(check, rows) {
  const model = repoModel(check, rows);
  const products = dataProducts();
  const results = check && Array.isArray(check.productResults) ? check.productResults : null;
  for (const entry of model.entries) {
    const product = entry.repo && entry.repo.product;
    if (!product || typeof product !== 'object') continue;
    entry.productText = productRowText(product, entry.repo, tagExampleOf(products, product));
    if (product.failed !== true) entry.hand = urgentHand(handOf(product, results), 5);
  }
  return model;
}

// The entries whose product waits for a tag with attacked CVEs among them, in
// the order of the rows.
function handWaiting() {
  if (!repoModelNow) return [];
  return repoModelNow.entries.filter((entry) => entry.hand && entry.hand.attacked > 0);
}

// The CVEs all the products of the check wait for, one over all repos.
function waitingMaybeTotal() {
  if (!repoModelNow) return 0;
  let total = 0;
  for (const entry of repoModelNow.entries) {
    const product = entry.repo && entry.repo.product;
    if (!product || product.failed === true) continue;
    if (Array.isArray(product.maybe)) total += product.maybe.length;
  }
  return total;
}

// The attacked CVEs among the ones the products wait for (the P1+ of the
// lookup's answer), so the subline names them among the waiters.
function waitingAttacked() {
  if (!repoModelNow) return 0;
  let total = 0;
  for (const entry of repoModelNow.entries) {
    if (entry.hand) total += entry.hand.attacked;
  }
  return total;
}

// The headline for a product whose attacked CVEs wait, in the pieces of the
// two tones: the words of handParts, one per span.
function handHeadline(entry) {
  return handParts(entry.repo.owner, entry.repo.name, entry.hand.attacked).map((text, i) =>
    el('span', i === 1 ? 'h-answer' : 'h-quiet', text)
  );
}

// The panel of the repos follows the answer: the rows of the model, or gone.
function syncRepoPanel() {
  if (!repoResults) return;
  if (!state.repoCheck || !repoModelNow) {
    repoResults.show(false);
    return;
  }
  repoResults.show(true);
  repoResults.setModel(repoModelNow.entries, state.repoKey);
}

// Pressing a row: the table, the counts and the picture show that repo's CVEs
// alone; pressing it again shows all. The rows keep their place, so the focus
// stays on the button that was pressed.
function pickRepo(entry) {
  const key = entry.repo.key;
  state.repoKey = state.repoKey === key ? null : key;
  for (const button of document.querySelectorAll('.repo-open')) {
    button.setAttribute(
      'aria-pressed',
      String(state.repoKey !== null && button.dataset.focusKey === 'repo-' + state.repoKey)
    );
  }
  state.page = 0;
  renderTable();
  renderGroups();
  drawPlots();
  announce(
    state.repoKey ? 'Showing only the CVEs of ' + repoNameOf(state.repoKey) + '.' : 'Showing all CVEs.'
  );
}

// A CVE that waits for the version, from a row of a product: the panel opens
// with the priority the lookup gave it, and the note says why it stands here.
function openHandCve(entry, item) {
  cvePanel.open(item.cve, {
    priority: item.priority,
    note: 'to check by hand',
    name: entry.repo.owner + '/' + entry.repo.name,
    from: 'hand-' + entry.repo.key + '-' + item.cve,
  });
}

// "Check the rest": ask only the repos that a limit or a failure left out,
// after a press, and join the answer to the last one.
let restBusy = false;
async function checkRest(panel, title) {
  const check = state.repoCheck;
  if (!check || restBusy || !repoPage) return;
  const repos = check.repos.filter((r) => r.status === 'limit' || r.status === 'failed');
  if (repos.length === 0) return;
  restBusy = true;
  let result = null;
  try {
    result = await repoPage.askRest(repos, panel);
  } finally {
    restBusy = false;
  }
  title.focus();
  // another text came meanwhile: this answer belongs to the old one
  if (!result || state.repoCheck !== check) return;
  for (const repo of result.repos) {
    const at = check.repos.findIndex((r) => r.key === repo.key);
    if (at !== -1) check.repos[at] = repo;
    else check.repos.push(repo);
  }
  for (const [id, advisory] of result.advisories) {
    if (!check.advisories.has(id)) check.advisories.set(id, advisory);
  }
  state.repoKey = null;
  state.malformed = findMalformed($('cve-text').value);
  renderNote();
  // the product lookup of the joined answer runs before the ranking, as after
  // every other answer
  rankAfterProducts(check);
}

// The repos of a drawing, counted, for the sentence of "Add to your repos".
function repoSystemCount(st) {
  return st.drawing.systems.filter((s) => s.repo).length;
}

// "Add to your repos" on the results of "Your list": the answers this check
// gave go into the environment, with the priorities the results screen uses,
// so the card names the same first update. It asks nobody. One repo pressed
// takes only that one, else every repo that was checked. The repos that are
// there already are renewed, and the ones over the limit are left out; the
// sentence says both, and the saved drawing is open before the answers go in.
async function addCheckedToEnv() {
  const check = state.repoCheck;
  if (!check || !envPage) return;
  const pressed = state.repoKey;
  const results = check.repos.filter((r) => (pressed ? r.key === pressed : isChecked(r)));
  if (!results.length) {
    toast('This repo could not be checked, so there is nothing to add.');
    return;
  }
  const store = envPage.store;
  // the saved drawing first, else the repos would replace it
  if (!store.state.ready) await store.start();
  const keys = keysOf(store.state);
  const renewed = results.filter((r) => keys.has(resultKey(r))).length;
  const before = repoSystemCount(store.state);
  const byCve = new Map();
  for (const row of state.rows) byCve.set(row.cve, row.priority);
  store.addChecked(results, check.advisories, (cve) => (byCve.has(cve) ? byCve.get(cve) : null));
  const added = repoSystemCount(store.state) - before;
  const leftOut = results.length - renewed - added;
  const parts = [];
  if (added > 0) parts.push(fmtInt(added) + (added === 1 ? ' repo added' : ' repos added'));
  if (renewed > 0) parts.push(fmtInt(renewed) + (renewed === 1 ? ' repo renewed' : ' repos renewed'));
  if (leftOut > 0) {
    parts.push(fmtInt(leftOut) + (leftOut === 1 ? ' repo left out' : ' repos left out') + ': "Your environment" holds 30');
  }
  const text = parts.length ? parts.join(', ') + '.' : 'Nothing to add.';
  announce(text);
  toast(text, { text: 'Your environment', run: () => { window.location.hash = '#environment'; } });
}

// End a running ranking: its late answer must not replace what stands now.
// A rescore waiting in the timer belongs to the old text too and goes, and so
// does the line "Ranking ...", which nobody would take away any more.
function dropScoring() {
  gate.begin();
  if (state.rescoring) hideBanner();
  window.clearTimeout(rescoreTimer);
  if (scoreController) scoreController.abort();
  state.rescoring = false;
  markDimmed();
  hideBanner();
}

function scheduleRescore() {
  window.clearTimeout(rescoreTimer);
  rescoreTimer = window.setTimeout(() => runScore({}), 300);
}

function markDimmed() {
  const on = state.rescoring;
  $('results-screen').querySelector('.list').classList.toggle('dimmed', on);
  $('results-screen').querySelector('.work').classList.toggle('dimmed', on);
}

// --- headline ---------------------------------------------------------

// The quiet line under the sub line: GitHub's own list, the SBOM
// read without a tag, also counts test and example folders, and does not say
// which package comes from where, so the page says it once.
const GITHUB_LIST_NOTE = "GitHub's lists also count test and example folders.";

// The line under the sub line: it stands when at least one repo was read from
// GitHub's own list and holds a CVE or a harmful name (githubListHolds), and
// not otherwise.
function syncSourceLine() {
  const line = $('repo-source-line');
  if (!line) return;
  const on = !!(repoModelNow && githubListHolds(repoModelNow.entries));
  line.hidden = !on;
  line.textContent = on ? GITHUB_LIST_NOTE : '';
}

function headlineText() {
  const s = state.summary;
  if (!s) return '';
  const attacked = s['P1+'];
  const submitted = fmtInt(s.submitted);
  let line;
  if (attacked === 0) line = 'No known attacks on any of the ' + submitted + ' CVEs';
  else if (attacked === 1) line = 'Attackers use 1 of the ' + submitted + ' CVEs';
  else line = 'Attackers use ' + fmtInt(attacked) + ' of the ' + submitted + ' CVEs';
  return line;
}

function renderHeadline() {
  const s = state.summary;
  const h = $('headline');
  h.replaceChildren();
  // with a repo check the headline names the worst repo that has a P1+ or a
  // P1; without one it is the headline of today
  const worst = repoModelNow ? headlineRepo(repoModelNow.entries) : null;
  const waiting = handWaiting();
  if (worst) {
    h.append(el('span', 'h-quiet', 'Start with '));
    h.append(el('span', 'h-answer', worst.name));
  } else if (s && s['P1+'] > 0) {
    // the two tones of every view: the quiet verb, the claim in red
    h.append(el('span', 'h-quiet', 'Attackers use '));
    h.append(el('span', 'h-answer', fmtInt(s['P1+']) + ' of the ' + fmtInt(s.submitted) + ' CVEs'));
  } else if (waiting.length > 0) {
    // the headline may not be calm while attacked CVEs wait for a tag: the
    // sentence of handParts stands, in the two tones of the page
    for (const node of handHeadline(waiting[0])) h.append(node);
  } else {
    h.append(el('span', 'h-quiet', headlineText()));
  }
  if (repoModelNow && s) {
    // the sentence of the repos: the checked and the not, the CVEs of the
    // repos and the attacked ones among them, and the ids of the box that are
    // not in the repos; and the CVEs the products wait for, when they stand
    const seen = new Set(typedCves($('cve-text').value));
    let extra = 0;
    for (const id of seen) if (!repoModelNow.repoCves.has(id)) extra += 1;
    let attacked = 0;
    for (const row of state.rows) {
      if (row.priority === 'P1+' && repoModelNow.repoCves.has(row.cve)) attacked += 1;
    }
    let sub = summaryLine(repoModelNow.entries, repoModelNow.repoCves.size, attacked, extra);
    const waitingTotal = waitingMaybeTotal();
    if (waitingTotal > 0) sub += ' ' + waitingText(waitingTotal, waitingAttacked());
    $('subline').textContent = sub;
  } else {
    const ranked = s ? fmtInt(s.submitted - s.Unscored) : '';
    let sub = fmtInt(s ? s.submitted : 0) + ' submitted, ' + ranked + ' ranked, ' + fmtInt(s ? s.Unscored : 0) + ' without a score.';
    if (state.sourceLabel) sub = 'From ' + state.sourceLabel + '. ' + sub;
    $('subline').textContent = sub;
  }
  const invalidLine = $('invalid-line');
  const parts = [];
  if (state.invalid.length > 0) parts.push('Not ranked: ' + listText(state.invalid) + '.');
  if (state.malformed.length > 0) {
    parts.push(fmtInt(state.malformed.length) + ' not recognised: ' + listText(state.malformed) + '.');
  }
  if (parts.length > 0) {
    invalidLine.hidden = false;
    invalidLine.textContent = parts.join(' ');
  } else {
    invalidLine.hidden = true;
    invalidLine.textContent = '';
  }
  // the quiet line of GitHub's list stands under the sub line
  syncSourceLine();
}

// --- thresholds -------------------------------------------------------

function syncThresholdControls() {
  $('cvss-thr').value = state.thresholds.cvss_threshold.toFixed(1);
  $('epss-thr').value = fmtPercent(state.thresholds.epss_threshold * 100);
  drawPlots();
}

// Percent without a trailing ".0": 20, 20.5
function fmtPercent(value) {
  const rounded = Math.round(value * 10) / 10;
  return rounded % 1 === 0 ? rounded.toFixed(0) : rounded.toFixed(1);
}

function setThreshold(patch, rescore) {
  Object.assign(state.thresholds, patch);
  // a change the person makes in the fields is the person's own: it is saved
  // as before, and it ends any view's own limits
  state.ownThresholds = { ...state.thresholds };
  writeSettings();
  updateViewLimitsLine();
  // a commit (request scheduled) is a new reference point for bad values
  if (rescore) state.thresholdSnapshot = { ...state.thresholds };
  drawPlots();
  if (rescore) scheduleRescore();
}

// Keeps aria-invalid and aria-describedby in step with the visual invalid
// state, and announces a field error through the one polite region.
// :user-invalid only matches after blur or a submit attempt, so a value the
// user is typing is tracked here too: the guide's fallback mechanism, used as
// the extension so an error shows as soon as a typed value is bad.
function wireValidation() {
  const fields = [$('cvss-thr'), $('epss-thr')];
  const flagged = new WeakSet();
  const announced = new WeakSet();
  const dirty = new WeakSet();
  let timer = null;
  let announcedField = null;

  const invalidShown = (input) =>
    input.matches(':user-invalid') || (dirty.has(input) && input.matches(':invalid'));

  const linkError = (input, shown) => {
    const errorId = input.dataset.error;
    if (!errorId) return;
    const ids = (input.getAttribute('aria-describedby') || '')
      .split(/\s+/)
      .filter((id) => id && id !== errorId);
    if (shown) ids.push(errorId);
    if (ids.length) input.setAttribute('aria-describedby', ids.join(' '));
    else input.removeAttribute('aria-describedby');
  };
  const sync = (input, shouldAnnounce) => {
    const invalid = invalidShown(input);
    if (invalid) {
      input.classList.add('user-invalid-fallback');
      if (shouldAnnounce && !announced.has(input)) {
        announced.add(input);
        announcedField = input;
        window.clearTimeout(timer);
        const error = document.getElementById(input.dataset.error);
        const label = input.labels && input.labels[0] ? input.labels[0].textContent.trim() + ': ' : '';
        timer = window.setTimeout(() => {
          $('status').textContent = label + (error ? error.textContent : 'the value is out of range.');
        }, 500);
      }
      input.setAttribute('aria-invalid', 'true');
      linkError(input, true);
      flagged.add(input);
    } else if (flagged.has(input) || input.getAttribute('aria-invalid') !== 'true') {
      input.classList.remove('user-invalid-fallback');
      input.setAttribute('aria-invalid', 'false');
      linkError(input, false);
      flagged.delete(input);
      announced.delete(input);
      if (announcedField === input) {
        window.clearTimeout(timer);
        $('status').textContent = '';
      }
    }
  };
  for (const input of fields) {
    sync(input, false);
    input.addEventListener('focus', () => {
      state.thresholdSnapshot = { ...state.thresholds };
    });
    input.addEventListener('blur', () => sync(input, true), true);
    input.addEventListener('input', () => {
      dirty.add(input);
      if (input.hasAttribute('aria-invalid')) sync(input, false);
      // the map moves at once; the request goes out when the value commits
      applyThresholdInput(input, false);
    });
    input.addEventListener('change', () => {
      dirty.add(input);
      sync(input, true);
      applyThresholdInput(input, true);
    }, true);
    input.addEventListener('invalid', (event) => {
      announced.add(event.target);
      sync(event.target, false);
    }, true);
  }
}

function applyThresholdInput(input, rescore) {
  if (!input.checkValidity()) {
    // an invalid value must not reach the API, and must not stick: go back
    // to the limits the field had when it was focused
    window.clearTimeout(rescoreTimer);
    if (state.thresholdSnapshot) {
      Object.assign(state.thresholds, state.thresholdSnapshot);
      // the limits of a view are never written to localStorage: the write
      // stands only when the limits are the person's own again
      if (!limitsDiffer(state.thresholds, state.ownThresholds)) writeSettings();
      updateViewLimitsLine();
      drawPlots();
    }
    return;
  }
  const value = Number(input.value);
  if (input.id === 'cvss-thr') setThreshold({ cvss_threshold: value }, rescore);
  else setThreshold({ epss_threshold: value / 100 }, rescore);
}

// The line beside the limits: while a view's own limits stand and differ
// from the person's own, the page says so and offers "Use mine".
// It is built here and nowhere else, so the sentence and the button are the
// same wherever the line is shown.
function updateViewLimitsLine() {
  const line = $('view-limits');
  if (!line) return;
  if (!limitsDiffer(state.thresholds, state.ownThresholds)) {
    line.hidden = true;
    line.replaceChildren();
    return;
  }
  line.replaceChildren();
  line.append(
    document.createTextNode(
      limitsLine(state.thresholds.cvss_threshold, state.thresholds.epss_threshold) + ' '
    )
  );
  const mine = el('button', 'link', 'Use mine');
  mine.type = 'button';
  mine.addEventListener('click', useMyLimits);
  line.append(mine);
  line.hidden = false;
}

// "Use mine": the person's own limits come back, as if they had been typed.
// The view's limits were never saved, so nothing is written here.
function useMyLimits() {
  Object.assign(state.thresholds, state.ownThresholds);
  syncThresholdControls();
  updateViewLimitsLine();
  if (state.rows.length) scheduleRescore();
  announce('Your limits are back.');
}

// --- map --------------------------------------------------------------

// Virtual drawing space, as in the approved mock.
const PLOT = { W: 760, H: 470, L: 46, R: 20, TP: 34, B: 44 };
const PLOT_NARROW = { W: 360, H: 380 };

const plots = [];

function plotGeom(plot) {
  const narrow = plot.wrap.clientWidth < 600;
  const geo = narrow ? { ...PLOT_NARROW, L: PLOT.L, R: PLOT.R, TP: PLOT.TP, B: PLOT.B } : PLOT;
  return geo;
}

function buildPlot(wrap, interactive) {
  const canvas = document.createElement('canvas');
  canvas.setAttribute('role', 'img');
  canvas.setAttribute(
    'aria-label',
    'Map of severity (CVSS, left to right) against likelihood of attack in 30 days (EPSS, bottom to top). The table below lists every CVE with the same numbers.'
  );
  const overlay = svgEl('svg', { class: 'plot-overlay', 'aria-hidden': 'true' });
  const wrapNode = el('div', 'plot-wrap');
  wrap.replaceChildren(wrapNode);
  wrapNode.append(canvas, overlay);
  // the limits are set in the number fields; the knobs are plain labels
  const knobs = {};
  for (const axis of ['x', 'y']) {
    const knob = el('span', 'knob');
    knob.setAttribute('aria-hidden', 'true');
    knob.dataset.axis = axis;
    knobs[axis] = knob;
    wrapNode.append(knob);
  }
  let tip = null;
  if (interactive) {
    tip = el('div', 'tip');
    tip.hidden = true;
    wrapNode.append(tip);
    canvas.addEventListener('pointermove', (event) => hoverPlot(event));
    canvas.addEventListener('pointerleave', () => {
      tip.hidden = true;
    });
    canvas.addEventListener('click', (event) => clickPlot(event));
  }
  const plot = { wrap: wrapNode, canvas, overlay, knobs, tip, interactive, points: [] };
  plots.push(plot);
  return plot;
}

function cssToVirtual(plot, geo, event) {
  const rect = plot.wrap.getBoundingClientRect();
  return {
    x: ((event.clientX - rect.left) / rect.width) * geo.W,
    y: ((event.clientY - rect.top) / rect.height) * geo.H,
    cssX: event.clientX - rect.left,
    cssY: event.clientY - rect.top,
    rect,
  };
}

function nearestPoint(plot, geo, pos) {
  const candidates = plot.points.map((point) => ({
    row: point.row,
    dist: Math.hypot((point.vx / geo.W) * pos.rect.width - pos.cssX, (point.vy / geo.H) * pos.rect.height - pos.cssY),
  }));
  // in a crowded spot the most urgent CVE wins, not the closest one
  return mostUrgentWithin(candidates, 16);
}

function hoverPlot(event) {
  const plot = event.currentTarget.__plot;
  if (!plot || !plot.tip) return;
  const geo = plotGeom(plot);
  const pos = cssToVirtual(plot, geo, event);
  const row = nearestPoint(plot, geo, pos);
  if (!row) {
    plot.tip.hidden = true;
    return;
  }
  const point = plot.points.find((p) => p.row === row);
  plot.tip.replaceChildren(
    el('b', null, row.cve),
    el('span', null, ' ' + row.priority + ', CVSS ' + (row.cvss ? row.cvss.score.toFixed(1) : '–') + ', EPSS ' + (row.epss ? pct(row.epss.score) : '–')),
  );
  plot.tip.hidden = false;
  plot.tip.style.setProperty('left', (point.vx / geo.W) * 100 + '%');
  plot.tip.style.setProperty('top', (point.vy / geo.H) * 100 + '%');
}

function clickPlot(event) {
  const plot = event.currentTarget.__plot;
  if (!plot) return;
  const geo = plotGeom(plot);
  const pos = cssToVirtual(plot, geo, event);
  const row = nearestPoint(plot, geo, pos);
  if (!row) return;
  $('filter').value = row.cve;
  state.text = row.cve;
  state.page = 0;
  renderTable();
  drawPlots();
  announce('Table filtered to ' + row.cve + '.');
}

function activeFilterSets() {
  return { groups: state.groups, text: state.text.toLowerCase().replaceAll('_', ' ').trim() };
}

function pointFaded(row, filters) {
  if (filters.groups.size > 0 && !filters.groups.has(row.priority)) return true;
  if (filters.text) {
    const hay = [row.cve, row.vendor ?? '', row.product ?? '']
      .join(' ')
      .toLowerCase()
      .replaceAll('_', ' ');
    if (!hay.includes(filters.text)) return true;
  }
  return false;
}

function drawPlots() {
  // at most one redraw per animation frame, however many things change at once
  if (drawQueued) return;
  drawQueued = true;
  window.requestAnimationFrame(() => {
    drawQueued = false;
    for (const plot of plots) drawPlot(plot);
  });
}
let drawQueued = false;

function drawPlot(plot) {
  const geo = plotGeom(plot);
  const cssWidth = Math.max(280, plot.wrap.clientWidth || geo.W);
  const cssHeight = (cssWidth * geo.H) / geo.W;
  const dpr = window.devicePixelRatio || 1;
  plot.canvas.style.setProperty('height', cssHeight + 'px');
  plot.canvas.width = Math.round(cssWidth * dpr);
  plot.canvas.height = Math.round(cssHeight * dpr);
  const ctx = plot.canvas.getContext('2d');
  const scale = (dpr * cssWidth) / geo.W;
  ctx.setTransform(scale, 0, 0, scale, 0, 0);
  ctx.clearRect(0, 0, geo.W, geo.H);

  const X = (v) => geo.L + ((geo.W - geo.L - geo.R) * v) / 10;
  const Y = (e) => geo.TP + (geo.H - geo.TP - geo.B) * epssPosition(e);
  const styles = getComputedStyle(document.documentElement);
  const color = (name) => styles.getPropertyValue(name).trim();
  // once per draw, not once per point
  const colors = {
    p1x: color('--p1x'),
    p1: color('--p1'),
    p2: color('--p2'),
    p3: color('--p3'),
    p4: color('--p4'),
    panel: color('--panel'),
    ink: color('--ink'),
    line: color('--line'),
  };
  const pointColor = { 'P1+': 'p1x', P1: 'p1', P2: 'p2', P3: 'p3', P4: 'p4' };

  // quadrant washes, as in the mock
  const x6 = X(state.thresholds.cvss_threshold);
  const y20 = Y(state.thresholds.epss_threshold);
  const right = geo.W - geo.R;
  const bottom = geo.H - geo.B;
  const wash = (fill, qx, qy, qw, qh) => {
    ctx.save();
    ctx.globalAlpha = 0.07;
    ctx.fillStyle = fill;
    ctx.fillRect(qx, qy, qw, qh);
    ctx.restore();
  };
  wash(colors.p1, x6, geo.TP, right - x6, y20 - geo.TP);
  wash(colors.p2, x6, y20, right - x6, bottom - y20);
  wash(colors.p3, geo.L, geo.TP, x6 - geo.L, y20 - geo.TP);

  // grid
  ctx.strokeStyle = colors.line;
  ctx.lineWidth = 1;
  for (const e of [0, 0.001, 0.01, 0.05, 0.5, 1]) {
    const y = Y(e);
    ctx.beginPath();
    ctx.moveTo(geo.L, y);
    ctx.lineTo(right, y);
    ctx.stroke();
  }

  // threshold lines
  ctx.strokeStyle = colors.ink;
  ctx.lineWidth = 1.5;
  ctx.setLineDash([6, 4]);
  ctx.beginPath();
  ctx.moveTo(x6, geo.TP);
  ctx.lineTo(x6, bottom);
  ctx.moveTo(geo.L, y20);
  ctx.lineTo(right, y20);
  ctx.stroke();
  ctx.setLineDash([]);

  // points: unscored are not on the map; P1+ diamonds are drawn last. The
  // pressed repo's CVEs alone stand while a row is pressed.
  const rows = plot.interactive ? visibleRows() : [];
  const filters = plot.interactive ? activeFilterSets() : { groups: new Set(), text: '' };
  const scored = rows.filter((row) => row.cvss && row.epss && row.cvss.score != null && row.epss.score != null);
  const small = scored.length > 400;
  const radius = small ? 4 : 7;
  const ordered = scored
    .slice()
    .sort((a, b) => (a.priority === 'P1+' ? 1 : 0) - (b.priority === 'P1+' ? 1 : 0));
  plot.points = [];
  for (const row of ordered) {
    const vx = X(row.cvss.score);
    const vy = Y(row.epss.score);
    const faded = pointFaded(row, filters);
    ctx.save();
    ctx.globalAlpha = faded ? 0.15 : small ? 0.75 : 1;
    ctx.fillStyle = colors[pointColor[row.priority] ?? 'p4'];
    ctx.strokeStyle = colors.panel;
    ctx.lineWidth = small ? 1 : 2;
    ctx.beginPath();
    if (row.priority === 'P1+') {
      const s = radius + 2;
      ctx.moveTo(vx, vy - s);
      ctx.lineTo(vx + s, vy);
      ctx.lineTo(vx, vy + s);
      ctx.lineTo(vx - s, vy);
      ctx.closePath();
    } else {
      ctx.arc(vx, vy, radius, 0, Math.PI * 2);
    }
    ctx.fill();
    ctx.stroke();
    ctx.restore();
    plot.points.push({ row, vx, vy });
  }

  drawOverlay(plot, geo, X, Y, x6, y20);
  placeKnobs(plot, geo, x6, y20);
}

function drawOverlay(plot, geo, X, Y, x6, y20) {
  const overlay = plot.overlay;
  overlay.setAttribute('viewBox', '0 0 ' + geo.W + ' ' + geo.H);
  const children = [];
  const narrow = plot.wrap.clientWidth < 600;

  const tick = (text, x, y, anchor) => {
    const node = svgEl('text', { x, y, 'text-anchor': anchor });
    node.textContent = text;
    children.push(node);
  };
  for (const e of [0, 0.001, 0.01, 0.05, 0.5, 1]) {
    tick((+(e * 100).toFixed(2)) + '%', geo.L - 6, Y(e) + 4, 'end');
  }
  for (const v of [0, 2, 4, 8, 10]) {
    tick(String(v), X(v), geo.H - geo.B + 18, 'middle');
  }
  tick('How severe (CVSS)', (geo.L + geo.W - geo.R) / 2, geo.H - 6, 'middle');
  tick('How likely in the next 30 days (EPSS)', 4, 14, 'start');

  const bottom = geo.H - geo.B;
  const quadrant = (name, sub, x, y, anchor) => {
    const q = svgEl('text', { class: 'q', x, y, 'text-anchor': anchor });
    q.textContent = name;
    children.push(q);
    if (!narrow) {
      const s = svgEl('text', { x, y: y + 18, 'text-anchor': anchor });
      s.textContent = sub;
      children.push(s);
    }
  };
  quadrant('P3', 'Likely, less severe', geo.L + 10, geo.TP + 22, 'start');
  quadrant('P4', 'Can wait', geo.L + 10, y20 + 34, 'start');
  quadrant('P2', 'Severe, not likely', x6 + 10, y20 + 24, 'start');
  quadrant('P1', 'Severe and likely', x6 + 10, geo.TP + 22, 'start');
  overlay.replaceChildren(...children);
}

function placeKnobs(plot, geo, x6, y20) {
  const bottom = geo.H - geo.B;
  const cvssKnob = plot.knobs.x;
  cvssKnob.style.setProperty('left', (x6 / geo.W) * 100 + '%');
  cvssKnob.style.setProperty('top', (bottom / geo.H) * 100 + '%');
  cvssKnob.textContent = state.thresholds.cvss_threshold.toFixed(1);

  const epssKnob = plot.knobs.y;
  epssKnob.style.setProperty('left', ((geo.L - 4) / geo.W) * 100 + '%');
  epssKnob.style.setProperty('top', (y20 / geo.H) * 100 + '%');
  epssKnob.textContent = fmtPercent(state.thresholds.epss_threshold * 100) + '%';
}

// --- groups -----------------------------------------------------------

function buildGroups() {
  const host = $('groups');
  host.replaceChildren();
  for (const key of PRIORITY_ORDER) {
    const [title, blurb] = GROUP_TEXT[key];
    const button = el('button');
    button.type = 'button';
    button.setAttribute('aria-pressed', 'false');
    button.dataset.group = key;
    button.append(glyph(key));
    const b = el('b');
    b.append(document.createTextNode(key === 'Unscored' ? title : key));
    if (key !== 'Unscored') {
      b.append(el('i'));
      b.append(document.createTextNode(title));
    }
    button.append(b);
    button.append(el('small', null, blurb));
    button.append(el('span', 'n', ''));
    button.addEventListener('click', () => {
      if (state.groups.has(key)) state.groups.delete(key);
      else state.groups.add(key);
      button.setAttribute('aria-pressed', state.groups.has(key) ? 'true' : 'false');
      // renderTable clamps the page into range
      renderTable();
      drawPlots();
      announce(
        state.groups.has(key)
          ? priorityText(key) + ' group filter on.'
          : priorityText(key) + ' group filter off.'
      );
    });
    host.append(button);
  }
}

// The counts at the right: the summary of the ranking, or, while a repo row is
// pressed, the counts of that repo's CVEs alone.
function groupCounts() {
  if (!state.repoKey || !state.repoCheck || state.rows.length === 0) return state.summary;
  const counts = { 'P1+': 0, P1: 0, P2: 0, P3: 0, P4: 0, Unscored: 0 };
  for (const row of visibleRows()) {
    const key =
      typeof row.priority === 'string' && Object.prototype.hasOwnProperty.call(counts, row.priority)
        ? row.priority
        : 'Unscored';
    counts[key] += 1;
  }
  return counts;
}

function renderGroups() {
  // no number stands before there is an answer: a 0 would read as one
  const counts = groupCounts();
  for (const button of $('groups').children) {
    const key = button.dataset.group;
    const n = counts ? counts[key] ?? 0 : null;
    button.querySelector('.n').textContent = n === null ? '' : fmtInt(n);
    button.classList.toggle('zero', n === 0);
    button.setAttribute('aria-pressed', state.groups.has(key) ? 'true' : 'false');
  }
}

// --- table ------------------------------------------------------------

const COLUMNS = [
  { key: 'priority', label: 'Priority' },
  { key: 'cve', label: 'CVE' },
  { key: 'vendor', label: 'Vendor and product' },
  { key: 'cvss', label: 'CVSS', right: true },
  { key: 'epss', label: 'EPSS', right: true },
  { key: 'due', label: 'CISA due date' },
  { key: null, label: '' },
];

function buildHead() {
  const row = $('table-head');
  row.replaceChildren();
  for (const column of COLUMNS) {
    const th = el('th');
    th.scope = 'col';
    if (column.right) th.className = 'r';
    if (column.key) {
      const button = el('button', null, column.label);
      button.type = 'button';
      button.setAttribute('aria-description', 'Sortable');
      // the invoker command needs the real attributes, not expando properties
      button.setAttribute('commandfor', 'results-table');
      button.setAttribute('command', '--sort');
      const arrow = el('span', 'arrow');
      arrow.setAttribute('aria-hidden', 'true');
      button.append(arrow);
      button.dataset.column = column.key;
      th.append(button);
      th.dataset.column = column.key;
    }
    row.append(th);
  }
  const table = $('results-table');
  const sort = (button) => {
    const th = button.closest('th');
    const column = th.dataset.column;
    if (state.sort.column === column) {
      state.sort.direction = state.sort.direction === 'asc' ? 'desc' : 'asc';
    } else {
      state.sort = { column, direction: firstDirection(column) };
    }
    for (const cell of row.children) cell.removeAttribute('aria-sort');
    th.setAttribute('aria-sort', state.sort.direction === 'asc' ? 'ascending' : 'descending');
    state.page = 0;
    renderTable();
    announce(
      'Sorted by ' +
        columnLabel(column) +
        ', ' +
        (state.sort.direction === 'asc' ? 'ascending' : 'descending') +
        ', ' +
        filteredSorted().length +
        ' rows.'
    );
  };
  table.addEventListener('command', (event) => {
    if (event.command === '--sort') sort(event.source);
  });
  if (!('commandForElement' in HTMLButtonElement.prototype)) {
    for (const button of row.querySelectorAll('button[data-column]')) {
      button.addEventListener('click', () => sort(button));
    }
  }
  for (const cell of row.children) {
    if (cell.dataset.column === state.sort.column) {
      cell.setAttribute('aria-sort', 'ascending');
    }
  }
}

function columnLabel(key) {
  return (COLUMNS.find((c) => c.key === key) || {}).label || key;
}

// The CVEs of the repo whose row is pressed, as a set; empty without one.
function repoCveSet(key) {
  const out = new Set();
  const check = state.repoCheck;
  if (!check || !key) return out;
  for (const repo of check.repos) {
    if (repo.key !== key) continue;
    for (const cve of cvesOf(repo, check.advisories).keys()) out.add(cve);
  }
  return out;
}

// The rows the table and the picture show: all of them, or the pressed repo's.
function visibleRows() {
  if (!state.repoKey || !state.repoCheck) return state.rows;
  const set = repoCveSet(state.repoKey);
  return state.rows.filter((row) => set.has(row.cve));
}

function repoNameOf(key) {
  const check = state.repoCheck;
  if (!check) return null;
  const repo = check.repos.find((r) => r.key === key);
  return repo ? repoNameText(repo, check.repos) : null;
}

function filteredSorted() {
  const tables = repoTablesFor();
  let filtered = filterResults(state.rows, {
    priorities: [...state.groups],
    text: state.text,
    extraOf: tables
      ? (row) => {
          const info = tables.byCve.get(row.cve);
          return info ? info.hay : '';
        }
      : null,
  });
  if (state.repoKey && state.repoCheck) {
    const set = repoCveSet(state.repoKey);
    filtered = filtered.filter((row) => set.has(row.cve));
  }
  return sortResults(filtered, state.sort.column, state.sort.direction);
}

// The head of the table: the name of the column that holds the packages of a
// repo check is "Package", the name of today's column otherwise. The button
// keeps its arrow, so only its text stands for the new name.
function syncPackageHead() {
  const th = $('table-head').querySelector('th[data-column="vendor"]');
  const button = th ? th.querySelector('button') : null;
  if (!button || !button.firstChild) return;
  const label = state.repoCheck ? 'Package' : 'Vendor and product';
  if (button.firstChild.nodeValue === label) return;
  button.firstChild.nodeValue = label;
  const words = state.repoCheck ? 'Filter by CVE, package or repo' : 'Filter by CVE, vendor or product';
  $('filter').placeholder = words;
  $('filter').setAttribute('aria-label', words);
}

function renderTable() {
  syncPackageHead();
  const sorted = filteredSorted();
  const pages = Math.max(1, Math.ceil(sorted.length / PAGE_SIZE));
  state.page = Math.min(state.page, pages - 1);
  const slice = sorted.slice(state.page * PAGE_SIZE, (state.page + 1) * PAGE_SIZE);

  // while a repo row is pressed the title names the repo, not "All"
  const name = state.repoKey && state.repoCheck ? repoNameOf(state.repoKey) : null;
  const what = fmtInt(sorted.length) + ' CVE' + (sorted.length === 1 ? '' : 's');
  $('list-title').textContent = name ? what + ' in ' + name : 'All ' + what;
  $('table-cap').textContent = (name ? what + ' in ' + name : 'All ' + what) + ', sorted by ' + columnLabel(state.sort.column);

  const body = $('table-body');
  body.replaceChildren();
  if (sorted.length === 0 && state.rows.length > 0) {
    const tr = el('tr');
    const td = el('td');
    td.colSpan = 7;
    td.append(document.createTextNode('No CVEs match the filters. '));
    const clear = el('button', 'btn', 'Clear filters');
    clear.type = 'button';
    clear.addEventListener('click', clearFilters);
    td.append(clear);
    tr.append(td);
    body.append(tr);
  }
  for (const row of slice) body.append(buildRow(row));

  const from = sorted.length === 0 ? 0 : state.page * PAGE_SIZE + 1;
  const to = Math.min(sorted.length, (state.page + 1) * PAGE_SIZE);
  $('showing').textContent =
    'Showing ' + fmtInt(from) + ' to ' + fmtInt(to) + ' of ' + fmtInt(sorted.length);
  $('pager').hidden = pages <= 1;
  $('prev-page').disabled = state.page === 0;
  $('next-page').disabled = state.page >= pages - 1;
}

function buildRow(row) {
  const tr = el('tr', 'row');

  const priority = el('td', 'c-pr');
  const wrap = el('span', 'pr');
  wrap.append(glyph(row.priority));
  // the priority as it stands on the screen: "Not rated yet", never the inner
  // "Unscored"; the exports and the group filter keep the inner value
  wrap.append(document.createTextNode(priorityText(row.priority)));
  priority.append(wrap);
  tr.append(priority);

  const id = el('th', 'c-id', row.cve);
  id.scope = 'row';
  // the order inside P2 first, then the quiet "Public exploit"
  // label beside the CVE id: both can stand, and "Public exploit"
  // stands second; the facts of the row carry the answers, and the label
  // functions decide where they stand
  const leads = leadsTag(row);
  if (leads) id.append(leads);
  const exploit = exploitTag(row.facts && row.facts.exploit, row.priority);
  if (exploit) id.append(exploit);
  tr.append(id);

  // in a repo check the column names the package of the row: its name with
  // its version in bold, how many more packages beside it, and the fixed
  // line under; a CVE in no repo keeps the product of today
  const tables = repoTablesFor();
  const info = tables ? tables.cells.get(row.cve) : null;
  const vendor = el('td', 'c-v');
  if (info) {
    const lead = el('span', 'pkg-lead');
    lead.append(el('b', null, info.lead));
    if (info.more) lead.append(document.createTextNode(' '), el('span', 'sub', info.more));
    vendor.append(lead, el('span', 'pkg-sub sub', info.sub));
  } else {
    for (const part of vendorCell(row)) {
      vendor.append(el('span', part.sub ? 'sub' : '', part.text));
      if (!part.sub) vendor.append(document.createTextNode(' '));
    }
  }
  tr.append(vendor);

  const cvss = el('td', 'r', row.cvss ? row.cvss.score.toFixed(1) : '–');
  cvss.dataset.l = 'CVSS';
  tr.append(cvss);
  // the likelihood in whole per cent, as everywhere on the page; the exact
  // number lives in the opened detail and in the CSV
  const epss = el('td', 'r', row.epss ? pct(row.epss.score) : '–');
  epss.dataset.l = 'EPSS';
  tr.append(epss);
  const due = el('td', 'c-k', row.kev && row.kev.due ? fmtDate(row.kev.due) : '');
  due.dataset.l = 'Due';
  tr.append(due);

  const cell = el('td', 'c-x');
  const button = el('button', 'x');
  button.type = 'button';
  // the name is written by hand, so it carries the labels too (tasks 69 and
  // 78), in the order the tags stand: "Details for CVE-…, easy to automate,
  // full control, public exploit" when the row shows both
  button.setAttribute(
    'aria-label',
    'Details for ' +
      row.cve +
      (hasLeadsTag(row) ? ', easy to automate, full control' : '') +
      (hasExploitTag(row.facts && row.facts.exploit, row.priority) ? ', public exploit' : '')
  );
  button.setAttribute('aria-haspopup', 'dialog');
  button.dataset.focusKey = 'row-' + row.cve;
  button.append(chevron());
  cell.append(button);
  tr.append(cell);
  // the whole row opens it; the button carries the keyboard and the name
  tr.addEventListener('click', () => {
    if (String(window.getSelection())) return; // text was marked, to copy it
    button.focus({ preventScroll: true });
    openRow(row);
  });
  return tr;
}

// The "In your repos" part of the detail: every package of the CVE with its
// fixed version and its repos, one line per package. The words come from
// site/repos/results.js; the names are text nodes, never markup.
function repoPartNode(lines) {
  const box = el('div', 'cp-repos');
  const head = el('p');
  head.append(el('strong', null, 'In your repos'));
  box.append(head);
  for (const line of lines) {
    const p = el('p');
    p.append(el('b', null, line.name), document.createTextNode(': ' + line.detail));
    box.append(p);
  }
  return box;
}

// A row of the reader's list in the panel: the reason the ranking gave, and why
// a CVE without an answer has none.
function openRow(row) {
  const missing = row.status === 'not found';
  const parts = [];
  if (row.reason) parts.push(partLine('Why here', row.reason.replace(/\.?$/, '.')));
  if (row.status !== 'ok') parts.push(partLine('Status', sentenceCase(row.status) + '.'));
  // in a repo check, the part that says which package the CVE sits in
  const tables = repoTablesFor();
  const info = tables ? tables.byCve.get(row.cve) : null;
  if (info && info.rows.length > 0) {
    parts.push(repoPartNode(repoPartLines(orderPackages(info.rows, state.repoKey), tables.byKey)));
  }
  cvePanel.open(row.cve, {
    priority: row.priority,
    // the name the row's product says everywhere: the one name of a product
    // known by its id, else the vendor and product as the data
    // writes them
    name: missing ? '' : rowProductName(row.vendor, row.product),
    parts,
    // leaving a limit field draws the table again, and the row with it
    from: 'row-' + row.cve,
    missing: missing ? 'The data does not hold this CVE. It may be new, or the number may be wrong.' : null,
  });
}

// Paging: show the new page, bring its start into view, announce it once, and
// hand focus to the other button when the pressed one becomes disabled.
function goPage(delta, pressedId) {
  state.page += delta;
  renderTable();
  const pages = Math.max(1, Math.ceil(filteredSorted().length / PAGE_SIZE));
  announce('Page ' + (state.page + 1) + ' of ' + pages);
  const behavior = window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth';
  const wrapper = document.querySelector('.tw');
  if (wrapper) wrapper.scrollIntoView({ block: 'start', behavior });
  const prev = $('prev-page');
  const next = $('next-page');
  if (pressedId === 'prev-page' && prev.disabled) next.focus();
  else if (pressedId === 'next-page' && next.disabled) prev.focus();
}

let filterAnnouncedAt = 0;
let filterTimer = null;

// While the user types, say the result at most once every 500 ms.
function announceFilterSoon() {
  const wait = Math.max(0, 500 - (Date.now() - filterAnnouncedAt));
  window.clearTimeout(filterTimer);
  filterTimer = window.setTimeout(() => {
    filterAnnouncedAt = Date.now();
    const n = filteredSorted().length;
    announce(
      n === 0
        ? 'No CVEs match the filter.'
        : n === 1
          ? '1 CVE matches the filter.'
          : fmtInt(n) + ' CVEs match the filter.'
    );
  }, wait);
}

function clearFilters() {
  state.groups = new Set();
  state.text = '';
  $('filter').value = '';
  state.page = 0;
  for (const button of $('groups').children) button.setAttribute('aria-pressed', 'false');
  renderTable();
  drawPlots();
  announce('Filters cleared.');
}

// --- exports ----------------------------------------------------------

// The JSON file holds the rows as the list has always written them (the CSV
// and JSON exports are unchanged). The worker now carries the facts
// in every row, so the file is written from this projection and the facts
// stay out of it, as they always did. In a repo check the four fields of the
// packages stand beside them, and null for a CVE the repos do not hold.
function jsonRow(r, tables) {
  const row = {
    cve: r.cve,
    priority: r.priority,
    reason: r.reason,
    status: r.status,
    cvss: r.cvss,
    epss: r.epss,
    kev: r.kev,
    vendor: r.vendor,
    product: r.product,
    published: r.published === undefined ? null : r.published,
  };
  if (tables) {
    const cells = repoCellsOf(tables, r);
    row.package = cells ? cells.packages : null;
    row.version = cells ? cells.versions : null;
    row.fixed_in = cells ? cells.fixed : null;
    row.repos = cells ? cells.repos : null;
  }
  return row;
}

function wireExports() {
  $('copy-csv-btn').addEventListener('click', async () => {
    const csv = toCsv(filteredSorted(), repoExtra());
    try {
      await navigator.clipboard.writeText(csv);
      announce('CSV copied to the clipboard.');
    } catch {
      announce('The clipboard is not available in this browser.');
    }
  });
  $('download-csv-btn').addEventListener('click', () => {
    download('cveque.csv', toCsv(filteredSorted(), repoExtra()), 'text/csv');
    announce('CSV download started.');
  });
  $('download-json-btn').addEventListener('click', () => {
    const tables = repoTablesFor();
    download(
      'cveque.json',
      JSON.stringify(filteredSorted().map((r) => jsonRow(r, tables)), null, 2),
      'application/json'
    );
    announce('JSON download started.');
  });
  $('prev-page').addEventListener('click', () => goPage(-1, 'prev-page'));
  $('next-page').addEventListener('click', () => goPage(1, 'next-page'));
}

// --- the Export menu, in the same place in every view -------------------

function tableCsv(header, rows) {
  return [header.map(csvCell).join(','), ...rows.map((r) => r.map(csvCell).join(','))].join('\r\n') + '\r\n';
}

// tableText (the cells as text, guarded like the CSV cells) comes from
// site/table-text.js, so its guard has unit tests of its own.

const LIST_HEADER = ['Priority', 'CVE', 'Vendor', 'Product', 'CVSS', 'EPSS', 'Status'];

// The rows and the text of "what you see" in the current view. The noun tells
// what the number counts: "rows" where the export holds one row per finding
// (a CVE on a system), "CVEs" where it holds distinct CVEs. One CVE in two
// systems is two rows, so those say "rows", never "CVEs".
function exportData() {
  const view = document.body.dataset.view;
  const st = envPage && envPage.store ? envPage.store.state : null;
  if (view === 'list') {
    const rows = filteredSorted();
    // in a repo check the four columns of the packages stand in the CSV and
    // in the text, as the table shows them
    const extra = repoExtra();
    const header = extra ? LIST_HEADER.concat(REPO_EXPORT_COLUMNS) : LIST_HEADER;
    const body = rows.map((r) => {
      const base = listRow(r);
      return extra ? base.concat(extra.cellsOf(r)) : base;
    });
    // the text carries one line for the products whose CVEs wait for a check
    // by hand, or whose lookup gave no answer; the CSV carries the rows alone
    const hand = state.repoCheck ? productExportLines(state.repoCheck, dataProducts()) : [];
    // and the quiet line of GitHub's own list stands once in the text
    const sourceNote = repoModelNow && githubListHolds(repoModelNow.entries) ? '\n' + GITHUB_LIST_NOTE : '';
    const text = tableText(header, body) + (hand.length ? '\n' + hand.join('\n') : '') + sourceNote;
    return { view, csv: toCsv(rows, extra), text, count: rows.length, noun: 'CVEs' };
  }
  if (view === 'latest' && latestPage) {
    const rows = latestPage.exportRows();
    return { view, csv: toCsv(rows), text: tableText(LIST_HEADER, rows.map(listRow)), count: rows.length, noun: 'CVEs' };
  }
  // the compare without systems shows the world's CVEs, so its file holds them
  const world = view === 'compare' && comparePage ? comparePage.worldRows() : null;
  if (world) {
    return { view: 'latest', csv: toCsv(world), text: tableText(LIST_HEADER, world.map(listRow)), count: world.length, noun: 'CVEs' };
  }
  if ((view === 'environment' || view === 'compare') && st) {
    const { rows, hand } =
      view === 'compare' && comparePage
        ? comparePage.exportRows()
        : { rows: st.findings || [], hand: st.unsure || [] };
    const { header, body } = findingsTable(st, rows, hand);
    return { view, csv: tableCsv(header, body), text: tableText(header, body), count: body.length, noun: 'rows' };
  }
  return { view, csv: '', text: '', count: 0, noun: 'CVEs' };
}

function listRow(r) {
  return [
    r.priority || '',
    r.cve || '',
    r.vendor || '',
    r.product || '',
    r.cvss ? r.cvss.score : '',
    r.epss ? r.epss.score : '',
    r.status || '',
  ];
}

function safeExportData() {
  try {
    return exportData();
  } catch {
    return { view: document.body.dataset.view, csv: '', text: '', count: 0, noun: 'CVEs' };
  }
}

// What the view file holds, in one sentence, before saving it.
function viewNoteText(d) {
  const view = d.view;
  const what =
    view === 'list' || view === 'latest'
      ? 'your CVE list'
      : 'your systems, versions and CVE list';
  return 'Save view contains ' + what + '. Share it only with people who may know them.';
}

function csvName(view) {
  return 'cveque-' + (view === 'list' || view === 'latest' ? 'list' : view) + '.csv';
}

// The reason the Export button stands off on the views that hold no list:
// the how page is text only, so there is nothing to export. The
// button is disabled and the reason stands where one looks: its title and
// its aria-description.
const EXPORT_OFF_REASON = 'There is nothing to export in this view.';

function syncExportButton(view) {
  const btn = $('export-btn');
  if (!btn) return;
  const off = view === 'how';
  btn.disabled = off;
  if (off) {
    btn.title = EXPORT_OFF_REASON;
    btn.setAttribute('aria-description', EXPORT_OFF_REASON);
  } else {
    btn.removeAttribute('title');
    btn.removeAttribute('aria-description');
  }
}

function wireExportMenu() {
  const btn = $('export-btn');
  const pop = $('export-pop');
  if (!btn || !pop) return;
  const note = $('export-note');
  const csvBtn = $('export-csv');
  const textBtn = $('export-text');
  const viewBtn = $('export-view');
  const setOpen = (open) => {
    pop.hidden = !open;
    btn.setAttribute('aria-expanded', String(open));
    if (open) {
      const d = safeExportData();
      note.textContent = viewNoteText(d);
      csvBtn.textContent = d.count ? 'CSV of ' + fmtInt(d.count) + ' ' + d.noun : 'CSV of what you see';
    }
  };
  // the menu answers to the arrow keys, so the role="menu" is true: the items
  // are walked with the arrows, Home and End, and Escape closes and returns
  const menuItems = () => [csvBtn, textBtn, viewBtn];
  btn.addEventListener('click', (event) => {
    event.stopPropagation();
    const open = pop.hidden;
    setOpen(open);
    if (open) csvBtn.focus();
  });
  pop.addEventListener('keydown', (event) => {
    const list = menuItems();
    const at = list.indexOf(document.activeElement);
    let next = -1;
    if (event.key === 'ArrowDown') next = at + 1;
    else if (event.key === 'ArrowUp') next = at - 1;
    else if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = list.length - 1;
    else return;
    event.preventDefault();
    list[(next + list.length) % list.length].focus();
  });
  document.addEventListener('click', (event) => {
    if (!pop.hidden && !pop.contains(event.target) && event.target !== btn) setOpen(false);
  });
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && !pop.hidden) {
      setOpen(false);
      btn.focus();
    }
  });
  csvBtn.addEventListener('click', () => {
    setOpen(false);
    const d = safeExportData();
    if (!d.count) {
      announce('There is nothing to export in this view yet.');
      return;
    }
    // a BOM, so Excel shows the names correctly
    download(csvName(d.view), '\uFEFF' + d.csv, 'text/csv;charset=utf-8');
    announce('The CSV download started.');
  });
  textBtn.addEventListener('click', async () => {
    setOpen(false);
    const d = safeExportData();
    if (!d.count) {
      announce('There is nothing to copy in this view yet.');
      return;
    }
    try {
      await navigator.clipboard.writeText(d.text);
      announce('Copied as text.');
      toast('Copied as text.');
    } catch {
      announce('The clipboard is not available in this browser.');
    }
  });
  viewBtn.addEventListener('click', () => {
    setOpen(false);
    saveView();
  });
}

// The repo lines of the box, as the view file keeps them: one per line, in
// the order the box holds them. Null when the box holds no repo line.
function repoLinesOfBox() {
  const box = $('cve-text');
  const lines = box ? readRepoLines(box.value).repos.map((r) => r.line) : [];
  return lines.length ? lines : null;
}

// The pieces of the view file for the current view: the input and the view,
// not the results.
function currentViewFilePieces() {
  const view = document.body.dataset.view;
  const st = envPage && envPage.store ? envPage.store.state : null;
  const drawing = st ? st.drawing : null;
  const hasEnv = !!(drawing && drawing.systems.some((s) => s.kind !== 'internet'));
  const envView = view === 'environment' || view === 'compare';
  return {
    view,
    filters: null,
    options: {
      cvss_threshold: state.thresholds.cvss_threshold,
      epss_threshold: state.thresholds.epss_threshold,
    },
    environment: hasEnv && envView ? JSON.parse(toFile(drawing)) : null,
    cves: view === 'list' ? typedCves($('cve-text') ? $('cve-text').value : '') : null,
    repos: view === 'list' ? repoLinesOfBox() : null,
    note: null,
    dataDate: (st && st.meta && st.meta.built_at) || null,
    counts:
      st && st.summary
        ? {
            p1plus: st.summary.p1plus,
            p1: st.summary.p1,
            p2: st.summary.p2,
            p3: st.summary.p3,
            p4: st.summary.p4,
            unscored: st.summary.unscored,
          }
        : null,
  };
}

function saveView() {
  const text = buildViewFile(currentViewFilePieces());
  download(viewFileName(), text, 'application/json');
  // the warning in the sentence, told twice: to the reader and where one looks
  const msg = 'The view was saved. It holds your input and the view, not the results.';
  announce(msg);
  toast(msg);
}

// The environment's own "Save": the drawing as a saved environment file, with
// the local day in its name. "Save view" in the Export menu keeps
// the view file; this is the drawing alone.
function saveEnvironment() {
  const st = envPage && envPage.store ? envPage.store.state : null;
  const drawing = st ? st.drawing : null;
  if (!drawing || !drawing.systems.some((s) => s.kind !== INTERNET)) {
    announce('There is nothing to save in the environment yet.');
    return;
  }
  download(environmentFileName(), toFile(drawing), 'application/json');
  const msg = 'The environment was saved. It holds your systems and versions, not the results.';
  announce(msg);
  toast(msg);
}

// Open a view file: replace what is there (asked in the page, and undoable for
// the drawing, the CVE list and the limits), then judge it with the data of
// the day. The file's name travels with it, so the line under the headline
// can name it, as for a report.
let pendingView = null; // the view file waiting for the answer: { view, name }
let viewUndo = null; // { drawing, cves, view, limits, ... } to restore on undo

function askOpenView(text, name) {
  let v;
  try {
    v = readViewFile(text);
  } catch (err) {
    announce(err && err.message ? err.message : 'That view file could not be read.');
    return false;
  }
  const st = envPage && envPage.store ? envPage.store.state : null;
  const hasEnv = !!(st && st.drawing.systems.some((s) => s.kind !== 'internet'));
  const hasList = !!(state.rows && state.rows.length) || !!($('cve-text') && $('cve-text').value.trim());
  // A file that changes the limits changes the page even when it is empty,
  // so an empty page asks too, and the question names the limits.
  const limits = viewLimitsOf(v.options, state.ownThresholds);
  const changesLimits = limitsDiffer(limits, state.ownThresholds);
  if (!hasEnv && !hasList && !changesLimits) {
    applyOpenView(v, name);
    return true;
  }
  // the question in the page, not a browser dialog; the name stands with the
  // file through the question, so Replace still knows it
  pendingView = { view: v, name: name || null };
  showViewAsk();
  return true;
}

function showViewAsk() {
  hideViewAsk();
  const bar = el('div', 'view-ask');
  bar.id = 'view-ask';
  bar.setAttribute('role', 'alertdialog');
  bar.setAttribute('aria-labelledby', 'view-ask-q');
  // the question names the limits of the file when they differ from the
  // person's own
  const limits = pendingView ? viewLimitsOf(pendingView.view.options, state.ownThresholds) : null;
  const named = limits && limitsDiffer(limits, state.ownThresholds) ? limits : null;
  const q = el('p', 'view-ask-q', askQuestion(named));
  q.id = 'view-ask-q';
  const rep = el('button', 'btn', 'Replace');
  rep.type = 'button';
  rep.addEventListener('click', () => answerViewAsk('replace'));
  const cancel = el('button', 'quiet', 'Cancel');
  cancel.type = 'button';
  cancel.addEventListener('click', () => answerViewAsk(null));
  bar.append(q, rep, cancel);
  document.body.append(bar);
  rep.focus();
}

function hideViewAsk() {
  const old = document.getElementById('view-ask');
  if (old) old.remove();
}

function answerViewAsk(mode) {
  const pending = pendingView;
  pendingView = null;
  hideViewAsk();
  if (!pending) return;
  if (!mode) {
    announce('The view was not opened.');
    return;
  }
  applyOpenView(pending.view, pending.name);
}

function applyOpenView(v, name) {
  // remember what is there, so undo brings it back: the drawing, the list,
  // the limits and the result that stood
  const st = envPage && envPage.store ? envPage.store.state : null;
  const hasEnv = !!(st && st.drawing && st.drawing.systems.some((s) => s.kind !== 'internet'));
  const hasList = !!(state.rows && state.rows.length) || !!($('cve-text') && $('cve-text').value.trim());
  const limits = viewLimitsOf(v.options, state.ownThresholds);
  const changesLimits = limitsDiffer(limits, state.thresholds);
  viewUndo = {
    drawing: st ? JSON.parse(JSON.stringify(st.drawing)) : null,
    cves: $('cve-text') ? $('cve-text').value : '',
    view: document.body.dataset.view,
    limits: { ...state.thresholds },
    sourceLabel: state.sourceLabel,
    fileNote: state.fileNote,
    // the result that stood: a ranked list is ranked again on undo; a repo
    // check is not asked again, and its result goes with the start screen
    ranked: !state.repoCheck && ((state.rows && state.rows.length > 0) || !!state.summary),
  };
  // The limits of the view hold for this view only: the numbers the file
  // brings, the person's own for the rest, and never written to localStorage
  // The line stands while they differ from the person's own.
  Object.assign(state.thresholds, limits);
  updateViewLimitsLine();
  syncThresholdControls();
  if (v.environment) {
    let restored = null;
    try {
      const knowledge = envPage && envPage.store ? envPage.store.state.knowledge : null;
      restored = fromFile(JSON.stringify(v.environment), knowledge).drawing;
    } catch {
      restored = null;
    }
    if (restored && envPage) {
      // the products the file brings take their entry off the list
      envPage.ctx.takeOffForDrawing(restored);
      envPage.ctx.setDrawing(() => restored, 'View opened');
    }
  }
  const hasIds = !!(v.cves && v.cves.length);
  const hasRepos = !!(v.repos && v.repos.length);
  // A ranking that still runs belongs to the old text: it must not come in
  // late over the new one (the gate and the drop). A view without a list
  // leaves the list alone, and its ranking too.
  if (hasRepos || hasIds) dropScoring();
  if (hasRepos) {
    // the box gets the repo lines (and the ids) of the file and then nothing
    // is asked: the person presses the button when they want the check. The
    // old result goes away, the way a file without ids clears it
    // (noIdsAnswer), so no old headline, row, chart, number or repo panel
    // stays anywhere.
    const lines = [];
    lines.push(...v.repos);
    if (v.cves) lines.push(...v.cves);
    $('cve-text').value = lines.join('\n');
    const nRepos = v.repos.length;
    const nIds = v.cves ? v.cves.length : 0;
    noIdsAnswer(
      'The view holds ' +
        fmtInt(nRepos) +
        (nRepos === 1 ? ' repo' : ' repos') +
        (nIds ? ' and ' + fmtInt(nIds) + (nIds === 1 ? ' CVE' : ' CVEs') : '') +
        '.'
    );
  } else if (hasIds) {
    // The ids are ranked at once, exactly as a report from "Open file" is
    // (rankCurrent, which asks nobody outside), with the limits of the view;
    // the line under the headline names the file, as for a report.
    $('cve-text').value = v.cves.join('\n');
    state.sourceLabel = name || null;
    state.fileNote = '';
    clearRepoCheck();
    if (extractCves($('cve-text').value).length === 0) {
      // ids the file holds that are no CVE ids at all: the old result goes
      // away, as a file without ids clears it
      noIdsAnswer('No CVE IDs found in the view file.');
    } else {
      rankCurrent();
    }
  } else if (changesLimits && (state.rows.length > 0 || state.rescoring)) {
    // The view has no list at all: the list on the page stays as it is, but
    // its rows must fit the limits, so they are ranked again with them.
    scheduleRescore();
  }
  if (v.view) window.location.hash = '#' + v.view;
  announce(
    'The view was opened. ' +
      (v.counts && v.dataDate ? 'It was saved with data of ' + v.dataDate + '. ' : '') +
      'Undo brings what you had back.'
  );
  // a page that held nothing says the view is open, not that it replaced
  showViewUndo(hasEnv || hasList || changesLimits ? 'The view replaced what you had.' : 'The view is open.');
  return true;
}

function showViewUndo(text) {
  hideViewUndo();
  const bar = el('div', 'view-undo');
  bar.id = 'view-undo';
  bar.append(document.createTextNode(text || 'The view replaced what you had.'));
  const undo = el('button', 'link', 'Undo');
  undo.type = 'button';
  undo.addEventListener('click', undoView);
  bar.append(undo);
  document.body.append(bar);
}

function hideViewUndo() {
  const old = document.getElementById('view-undo');
  if (old) old.remove();
}

function undoView() {
  if (!viewUndo) return;
  const st = envPage && envPage.store ? envPage.store.state : null;
  const undo = viewUndo;
  viewUndo = null;
  hideViewUndo();
  // A ranking that still runs (the view's) belongs to the new text: it must
  // not come in late over the old one (the gate and the drop).
  dropScoring();
  if (undo.drawing && st && envPage) {
    const drawing = undo.drawing;
    envPage.ctx.setDrawing(() => drawing, 'the view was undone');
  }
  if ($('cve-text')) $('cve-text').value = undo.cves;
  // An old repo check is not asked again, as today; its panel goes with it.
  clearRepoCheck();
  // undo brings the limits back too, so the view's own limits never outlive
  // the undo
  if (undo.limits) {
    Object.assign(state.thresholds, undo.limits);
    syncThresholdControls();
    updateViewLimitsLine();
  }
  if (undo.view) window.location.hash = '#' + undo.view;
  if (undo.ranked) {
    // The old ranked list is ranked again, its name in the line included.
    state.sourceLabel = undo.sourceLabel;
    state.fileNote = undo.fileNote;
    rankCurrent();
  } else {
    // No result that could come back stood there: the start screen is there
    // again, and the result of the view never stays on the screen.
    state.sourceLabel = null;
    state.fileNote = undo.fileNote || '';
    state.malformed = findMalformed($('cve-text') ? $('cve-text').value : '');
    state.rows = [];
    state.invalid = [];
    state.summary = null;
    state.page = 0;
    renderAll();
    renderNote();
    $('results-screen').hidden = true;
    $('start-screen').hidden = false;
  }
  announce('What you had is back.');
}

function download(name, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = el('a');
  link.href = url;
  link.download = name;
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// --- wiring -----------------------------------------------------------

function renderAll() {
  repoModelNow = state.repoCheck ? modelOf(state.repoCheck, state.rows) : null;
  renderHeadline();
  renderGroups();
  renderTable();
  drawPlots();
  syncRepoPanel();
  const unscored = state.summary ? state.summary.Unscored : 0;
  $('unscored-note').textContent =
    unscored > 0
      ? unscored === 1
        ? '1 CVE is not rated yet and is not on the map.'
        : fmtInt(unscored) + ' CVEs are not rated yet and are not on the map.'
      : '';
}

// --- views ---------------------------------------------------------------
// #latest (the default, also for an empty hash) shows the first page;
// #environment shows the drawing; #list shows the page of today. The view and
// the period of the first page live in the hash (#latest/rank/month), so Back
// works. The list and the environment keep their state when one switches:
// their screens are only hidden by CSS (body[data-view]), never rebuilt.

function applyView() {
  const route = parseHash(window.location.hash);
  document.body.dataset.view = route.view;
  // the hidden attribute keeps the compare view out of the other views'
  // layout until the CSS shows it
  const compareSec = $('compare-view');
  if (compareSec) compareSec.hidden = route.view !== 'compare';
  const nav = document.querySelector('.viewnav');
  if (nav) {
    const home = {
      latest: '#latest',
      environment: '#environment',
      compare: '#compare',
      list: '#list',
    }[route.view];
    let current = null;
    for (const a of nav.querySelectorAll('a')) {
      if (a.hash === home) {
        a.setAttribute('aria-current', 'page');
        current = a;
      } else a.removeAttribute('aria-current');
    }
    // The row scrolls sideways when it does not fit; move only the row itself
    // (its scrollLeft) so the current link is whole and the logo and the rest
    // of the header stay put. scrollIntoView would scroll the page and the bar
    // too, which is what pushed the logo off the edge in the compare.
    syncNav();
  }
  // every view names itself, so the tab and the history tell them apart
  document.title = VIEW_TITLES[route.view] || 'CVEQue';
  // the how page takes the focus on its heading when it opens, and
  // its Export button is off: the page holds no list to export, and the
  // button says why where one looks
  if (route.view === 'how') {
    const heading = $('how-title');
    if (heading) heading.focus();
  }
  syncExportButton(route.view);
  if (latestPage) latestPage.route(route);
  if (route.view === 'compare' && comparePage && envPage) comparePage.render(envPage.store.state);
  // the environment asks for the world's CVEs only once someone opens it
  if (route.view === 'environment' && envPage) envPage.render();
}

// The row of links: the current link whole in view, and the fade at the right
// edge only while the row goes on past it. The rects are read again after the
// fonts swap and on a resize, so the link is whole with the real font too.
function syncNav() {
  const nav = document.querySelector('.viewnav');
  if (!nav) return;
  const current = nav.querySelector('a[aria-current=page]');
  if (current) {
    for (let pass = 0; pass < 2; pass++) {
      const navBox = nav.getBoundingClientRect();
      const linkBox = current.getBoundingClientRect();
      const pad = 8;
      if (linkBox.left < navBox.left) {
        nav.scrollLeft -= navBox.left - linkBox.left + pad;
      } else if (linkBox.right > navBox.right) {
        nav.scrollLeft += linkBox.right - navBox.right + pad;
      } else {
        break;
      }
    }
  }
  const goesOn =
    nav.scrollWidth > nav.clientWidth + 1 &&
    nav.scrollLeft < nav.scrollWidth - nav.clientWidth - 1;
  nav.classList.toggle('goes-on', goesOn);
}

// The header link of the environment shows its number of urgent CVEs, so a
// saved environment is visible from the first page. While no certain P1+ or P1
// stands but attacked CVEs wait to be checked by hand, the number stands as
// "?" with the count, and the line under the first page's headline says they
// may hit the reader's systems and links to "Your environment".
function updateEnvNav(st) {
  const link = $('nav-env-count');
  const label = $('nav-env');
  // the compare tells the same story as the environment: it is told again
  // when the story changes
  const view = document.body.dataset.view;
  if (view === 'compare' && comparePage) comparePage.render(st);
  // the first page reads the layouts of the environment: when they land, its
  // tabs and its picture follow
  if (latestPage) latestPage.refresh();
  const real = !!(st && st.drawing && st.drawing.systems.some((s) => s.kind !== INTERNET));
  const sum = st && st.summary ? st.summary : null;
  const urgent = sum ? (sum.p1plus || 0) + (sum.p1 || 0) : 0;
  const handP1plus = sum && sum.hand ? sum.hand.p1plus || 0 : 0;
  if (link && label) {
    if (real && urgent > 0) {
      link.hidden = false;
      link.textContent = fmtInt(urgent);
      label.setAttribute('aria-label', 'Your environment, ' + fmtInt(urgent) + ' urgent CVEs');
    } else if (real && handP1plus > 0) {
      // no certain P1+ or P1: the attacked ones to check by hand stand as
      // "?" with the count, and the name says what they are
      link.hidden = false;
      link.textContent = '?' + fmtInt(handP1plus);
      label.setAttribute(
        'aria-label',
        'Your environment, ' + fmtInt(handP1plus) + ' attacked CVE' + (handP1plus === 1 ? '' : 's') + ' to check by hand'
      );
    } else {
      link.hidden = true;
      label.removeAttribute('aria-label');
    }
  }
  updateHandLine(real, urgent, handP1plus);
}

// The line under the first page's headline: while the environment holds
// attacked CVEs to check by hand and no certain P1+ or P1, it says they may
// hit the reader's systems, and "check by hand" leads to "Your environment".
// Nothing when there is no saved environment or the certain ones stand.
function updateHandLine(real, urgent, handP1plus) {
  const line = $('latest-hand');
  if (!line) return;
  if (!real || urgent > 0 || !handP1plus) {
    line.hidden = true;
    line.replaceChildren();
    return;
  }
  const lead =
    fmtInt(handP1plus) +
    (handP1plus === 1 ? ' attacked CVE may hit your systems: ' : ' attacked CVEs may hit your systems: ');
  const link = el('a', null, 'check by hand');
  link.href = '#environment';
  line.replaceChildren(document.createTextNode(lead), link, document.createTextNode('.'));
  line.hidden = false;
}

// A CVE of the world, opened from any view. A box of the drawing that could be
// it gives its own button; everywhere else the button is "I run this". Beside
// them both stands "I don't have PHP" when the row names a product.
function openWorld(t, opts = {}) {
  const actions = opts.actions
    ? opts.actions.slice()
    : [{ text: 'I run this', main: true, run: () => runThisInEnv(t) }];
  const hide = worldHideAction(t);
  if (hide) actions.push(hide);
  openWorldCve(cvePanel, t, {
    icon: latestPage ? latestPage.iconOf(t.name, t.kind) : null,
    note: opts.note,
    actions,
  });
}

// The product of a world row as the button and the list name it: the row's own
// name when the data gives one, else the name the environment data writes for
// its product. '' when the row names nothing.
function worldNameOf(t) {
  const own = typeof t.name === 'string' ? t.name.trim() : '';
  if (own && own !== t.cve) return own;
  if (t.product) {
    const hit = entityIds(t.product)
      ? (envPage.store.state.environment.products || []).find((p) => (p.cpe || []).includes(t.product))
      : null;
    if (hit && hit.name) return String(hit.name);
    return prettyName(String(t.product).split(':').pop());
  }
  return '';
}

function worldHideAction(t) {
  const name = worldNameOf(t);
  // a row without a product and without a real name names nothing, so it gets
  // no button ("No product named")
  if (!t.product && !name) return null;
  return {
    text: hideText(name),
    run: (from) => {
      // the focus is read before the rows go away and the lists redraw
      const refocus = focusNextAfter(from);
      hideWorldProduct(t, name);
      refocus();
    },
  };
}

// The rows the toast of a hide counts: the first page's rows when they are
// loaded, else the "could be yours" rows, else the world list.
function worldRowsNow() {
  if (latestPage) {
    const rows = latestPage.rows();
    if (rows.length) return rows;
  }
  const ctx = envPage && envPage.ctx;
  if (ctx) {
    const could = ctx.could().rows;
    if (could.length) return could;
    const world = ctx.world();
    if (world && world.first) return world.first;
  }
  return [];
}

// "I don't have PHP": the product goes on the list, its rows go away with the
// line that says how many and offers them back, and the toast says it and
// offers Undo. Undo takes the entry off again and every row comes back. It
// changes no priority: an attacked CVE of a hidden product is hidden too, and
// the toast says how many of them were attacked.
function hideWorldProduct(t, name) {
  const entry = { product: t.product || null, name };
  const mine = worldRowsNow().filter((row) => rowBelongs(entry, row, entityIds));
  const attacked = mine.filter((row) => row.priority === 'P1+').length;
  notMine.add(entry);
  const said = hiddenSentence(name, mine.length, attacked);
  announce(said);
  toast(said, { text: 'Undo', run: () => notMine.remove(entry) });
}

// "I run this": the product joins the environment and the cursor lands in its
// version field. The knowledge's own product when it knows this one (its logo,
// its version forms), otherwise the product as the data names it.
function runThisInEnv(t) {
  const ctx = envPage && envPage.ctx;
  const knowledge = ctx && ctx.knowledge();
  // a row whose product the data does not name may still be one we know by name
  const byName = () =>
    knowledge &&
    knowledge.kinds().find((kind) => {
      const entry = knowledge.get(kind);
      return entry && entry.cpe && entry.cpe.length && entry.name === t.name;
    });
  const known = (t.product && ctx ? ctx.nvdKind.get(t.product) : byName()) || null;
  runOptionInEnv({
    label: t.name,
    data: { kind: known || 'box', name: t.name, products: !known && t.product ? [t.product] : null },
  });
}

// A suggestion of the field: the same way into the environment. From the
// first page the sentence says "added to your systems."; `typed` is the text
// of the field when no suggestion equals it, and the sentence then says what
// was made of the text.
function runOptionInEnv(option, typed) {
  window.location.hash = '#environment';
  if (envPage && envPage.ctx) envPage.ctx.addFromOption(option, { firstPage: true, typed: typed || null });
}

// A typed list of products: every first hit that is no guess in one step, with
// one Undo, and the parts without a hit and the parts that are a guess named
// in the sentence. The same door as a single suggestion: the environment, and
// the hash says it.
function runManyInEnv(options, misses, unclear) {
  window.location.hash = '#environment';
  if (envPage && envPage.ctx) envPage.ctx.addMany(options, misses, unclear);
}

// "I run something like this": the starting drawing the layout brings, with
// the internet as its fixed first system. Without a start the layout has no
// button and this never runs.
function startDrawingOf(layout) {
  const start = layout.start || { systems: [], uses: [] };
  const systems = [
    { id: 'internet', kind: INTERNET, name: 'Internet', version: null, products: null, uses: [] },
  ];
  const map = new Map([['internet', 'internet']]);
  for (const s of start.systems || []) {
    const id = String(s.id || '');
    if (!id || map.has(id)) continue;
    map.set(id, id);
    systems.push({
      id,
      kind: String(s.kind || 'box'),
      name: s.name || id,
      version: null,
      products: null,
      uses: [],
    });
  }
  const byId = new Map(systems.map((s) => [s.id, s]));
  for (const pair of start.uses || []) {
    const a = map.get(String(pair[0]));
    const b = map.get(String(pair[1]));
    if (a && b && a !== b) byId.get(a).uses.push(b);
  }
  return { systems, seq: systems.length };
}

// The layout's systems in the environment: "replace" sets them as the whole
// drawing, "add" keeps what is there and adds what is not there yet.
function applyLayoutStart(layout, mode) {
  if (!envPage || !envPage.ctx || !layout.start) return;
  const start = startDrawingOf(layout);
  // the products the layout brings take their entry off the list
  envPage.ctx.takeOffForDrawing(start);
  envPage.ctx.setDrawing((drawing) => {
    if (mode === 'replace') return start;
    let next = withInternet(drawing);
    const netId = next.systems.find((s) => s.kind === INTERNET).id;
    const taken = new Set(next.systems.map((s) => s.id));
    const map = new Map([['internet', netId]]);
    for (const s of start.systems) {
      if (s.id === 'internet' || taken.has(s.id)) continue;
      taken.add(s.id);
      map.set(s.id, s.id);
      next = {
        systems: [
          ...next.systems,
          { id: s.id, kind: s.kind, name: s.name, version: null, products: null, uses: [] },
        ],
        seq: next.seq + 1,
      };
    }
    const byId = new Map(next.systems.map((s) => [s.id, s]));
    for (const pair of start.uses || []) {
      const a = map.get(String(pair[0]));
      const b = map.get(String(pair[1]));
      if (a && b && a !== b && byId.get(a) && !byId.get(a).uses.includes(b)) {
        byId.get(a).uses.push(b);
      }
    }
    return next;
  }, layout.name + ' added');
  window.location.hash = '#environment';
}

// The button of a layout with a start: straight in when the environment is
// empty, otherwise the page asks first.
function runLayoutInEnv(layout) {
  if (!envPage || !envPage.ctx || !layout.start) return;
  const st = envPage.store.state;
  // the empty drawing holds only the internet: nothing there to keep
  const has = !!(st && st.drawing && st.drawing.systems.some((s) => s.kind !== INTERNET));
  if (has) {
    if (latestPage) latestPage.askLayout(layout);
    return;
  }
  applyLayoutStart(layout, 'replace');
}

// The answer of the question above: add, replace, or leave the drawing be.
function layoutAsk(layout, mode) {
  if (mode === 'add' || mode === 'replace') applyLayoutStart(layout, mode);
}

// --- the list of the top bar: its two doors into the page -------------------

// The name of a row: "Your environment" opens with its card, as a tile does.
// The tiles stand a tick after the view opens, so the press waits for them.
function openRepoCard(systemId) {
  window.location.hash = '#environment';
  let tries = 0;
  const open = () => {
    const tile = document.querySelector('.tile[data-id="' + systemId + '"]');
    if (!tile) return false;
    tile.click();
    return true;
  };
  if (open()) return;
  const timer = window.setInterval(() => {
    tries += 1;
    if (open() || tries > 20) window.clearInterval(timer);
  }, 50);
}

// The question before a list in the box is replaced, in the shape the page's
// own question stands in: Replace and Cancel, and Undo brings the old back.
function askReplaceList(run) {
  hideViewAsk();
  const bar = el('div', 'view-ask');
  bar.id = 'view-ask';
  bar.setAttribute('role', 'alertdialog');
  bar.setAttribute('aria-labelledby', 'view-ask-q');
  const q = el(
    'p',
    'view-ask-q',
    'Your list holds other CVEs. Replace it with the repos of your Git repos? Undo brings the old list back.'
  );
  q.id = 'view-ask-q';
  const rep = el('button', 'btn', 'Replace');
  rep.type = 'button';
  rep.addEventListener('click', () => {
    hideViewAsk();
    run();
  });
  const cancel = el('button', 'quiet', 'Cancel');
  cancel.type = 'button';
  cancel.addEventListener('click', () => {
    hideViewAsk();
    announce('The list was not replaced.');
  });
  bar.append(q, rep, cancel);
  document.body.append(bar);
  rep.focus();
}

// "Show their CVEs": the repos of the drawing go into the box of the list. The
// session's answers show the results at once; else the box stands filled and
// the button of the list asks. A list that is there is not lost: the page's
// question stands first, and Undo brings the old list back.
function showRepoCves(text, kept) {
  const box = $('cve-text');
  if (!box) return;
  const old = box.value;
  const replaces = old.trim() !== '' && old !== text;
  const apply = () => {
    viewUndo = replaces
      ? {
          drawing: null, // only the list was replaced
          cves: old,
          view: document.body.dataset.view,
          limits: { ...state.thresholds },
          sourceLabel: state.sourceLabel,
          fileNote: state.fileNote,
          ranked: !state.repoCheck && ((state.rows && state.rows.length > 0) || !!state.summary),
        }
      : null;
    box.value = text;
    clearRepoCheck();
    window.location.hash = '#list';
    if (kept) {
      onRepoChecked({ repos: kept.repos, advisories: kept.advisories });
    } else {
      dropScoring();
      $('results-screen').hidden = true;
      $('start-screen').hidden = false;
      announce('The repos of your Git repos stand in your list; its button checks them.');
    }
    if (viewUndo) showViewUndo('The list was replaced.');
  };
  if (replaces) askReplaceList(apply);
  else apply();
}

// CVE IDs typed or dropped on the first page go to the list, ranked there.
// The environment view walks the same way through the same function.
function goToList(text) {
  const textarea = $('cve-text');
  if (!textarea) return;
  textarea.value = text;
  clearRepoCheck();
  window.location.hash = '#list';
  // a text with repos only fills the box and shows the start screen with the
  // button; only a text without repos ranks straight away
  if (readRepoLines(text).repos.length > 0) {
    dropScoring();
    $('results-screen').hidden = true;
    $('start-screen').hidden = false;
    return;
  }
  window.setTimeout(() => {
    const rank = $('rank-btn');
    if (rank) rank.click();
  }, 0);
}

function init() {
  const params = new URLSearchParams(window.location.search);
  if (params.get('theme') === 'light' || params.get('theme') === 'dark') {
    document.documentElement.dataset.theme = params.get('theme');
  }
  // the one privacy sentence, from the one constant
  const note = $('privacy-note');
  const counter = counterOf(document);
  if (note) note.textContent = PRIVACY_NOTE + (counter ? COUNTER_NOTE : '');
  countVisit(counter, navigator, () => new Image());
  // The how page tells the date of the data from the same source
  // as the header: whatever the header's date slot shows, the how page shows.
  // The header's line is "Data from <day>[, older than 48 hours]."; the
  // how page's sentence already says "is from" and closes with its own full
  // stop, so the span holds the day and the age, without the prefix and
  // without the stop. While the slot holds no day (the files still come, or
  // never came), the sentence is left out.
  const howDate = $('how-data-from');
  const howLine = $('how-date-line');
  const headDate = $('data-from');
  if (howDate && howLine && headDate && typeof MutationObserver === 'function') {
    const mirrorDate = () => {
      let rest = headDate.textContent;
      howLine.hidden = !rest.startsWith('Data from ');
      if (rest.startsWith('Data from ')) rest = rest.slice('Data from '.length);
      if (rest.endsWith('.')) rest = rest.slice(0, -1);
      howDate.textContent = rest;
    };
    mirrorDate();
    new MutationObserver(mirrorDate).observe(headDate, {
      childList: true,
      characterData: true,
      subtree: true,
    });
  }
  envPage = startEnvPage({
    api,
    onState: updateEnvNav,
    save: saveEnvironment,
    // the rows of the first page, for the environment without systems
    fillWorld: (host, world, n) => latestPage && latestPage.fillWorld(host, world, n),
    panel: cvePanel,
    openWorld,
    notMine,
    goToList,
    // a repo line of an add field opens the list of the top bar on it
    openRepoList: () => {
      if (repoList) repoList.open();
    },
  });
  comparePage = startComparePage({
    env: envPage,
    lineIcons: envPage.ctx.lineIcons,
    onSay: announce,
    getWorld: () => api.getOverview('week'),
    worldIcon: (name, kind) => latestPage.iconOf(name, kind),
    notMine,
  });
  latestPage = startLatestPage({
    api,
    env: envPage,
    // the stacks join the suggestions of the first page too
    search: (text) => envPage.ctx.searchProducts(text, { stacks: true }),
    onOpenCve: openWorld,
    onChoose: runOptionInEnv,
    onChooseMany: runManyInEnv,
    onRunLayout: runLayoutInEnv,
    onLayoutAsk: layoutAsk,
    onGoList: goToList,
    notMine,
    onError: (message, retry) => {
      loadBar.fail();
      showBanner(message, { retry });
    },
    onSuccess: () => hideBanner(),
    onSay: announce,
    builtAt: () => (state.meta && state.meta.built_at) || null,
  });
  applyView();
  window.addEventListener('hashchange', applyView);
  // the row of links: the fade follows the scroll, the whole link the resize
  // and the swap of the font
  const navRow = document.querySelector('.viewnav');
  if (navRow) navRow.addEventListener('scroll', () => syncNav());
  window.addEventListener('resize', () => syncNav());
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(() => syncNav());
  readSettings();

  buildGroups();
  buildHead();
  buildPlot($('start-plot'), false);
  const resultsPlot = buildPlot($('results-plot'), true);
  resultsPlot.canvas.__plot = resultsPlot;
  for (const plot of plots) plot.canvas.__plot = plot;

  wireStartScreen();
  repoPage = startRepoPage({
    box: $('cve-text'),
    panel: $('drop-zone'),
    mainBtn: $('rank-btn'),
    announce,
    storage: window.localStorage,
    onRank: () => rankCurrent(),
    onChecked: onRepoChecked,
  });
  // the results panel of the repo check, in the place of the chart
  repoResults = startRepoResults({
    section: document.querySelector('#results-screen .panel.map'),
    onPick: pickRepo,
    onRest: checkRest,
    onAdd: addCheckedToEnv,
    onHand: openHandCve,
  });
  // the list of the top bar: one place for the repos of the drawing, and the
  // page tells it about every change of the store, also the progress
  repoList = startRepoList({
    store: envPage.store,
    say: announce,
    showCves: showRepoCves,
    openCard: openRepoCard,
    // the page hears of every add, so its line under the headline says what
    // joined and what it waits for
    noteAdded: (systems) => envPage.noteReposAdded(systems),
  });
  envPage.ctx.repo.onStoreChange((st, only) => repoList.onStore(st, only));
  wireValidation();
  wireExports();
  wireExportMenu();
  // a small hook for the end-to-end checks: only with ?debug, so an ordinary
  // page keeps the export private
  if (new URLSearchParams(window.location.search).has('debug')) {
    window.__cpvExport = {
      saveText: () => buildViewFile(currentViewFilePieces()),
      open: (text) => askOpenView(text),
      data: () => safeExportData(),
      // the points the picture holds, for the end-to-end checks
      points: () => {
        const plot = plots.find((p) => p.interactive);
        return plot ? plot.points.map((pt) => pt.row.cve) : null;
      },
    };
  }

  $('filter').addEventListener('input', (event) => {
    state.text = event.target.value;
    // the page clamps in renderTable; no reset here
    renderTable();
    drawPlots();
    announceFilterSoon();
  });
  $('banner-retry').addEventListener('click', () => {
    const action = state.retry;
    hideBanner();
    if (action) action();
  });

  const observer = new ResizeObserver(() => drawPlots());
  for (const plot of plots) observer.observe(plot.wrap);
  // the canvas holds its own copy of the colours: repaint when the system
  // theme flips
  window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => drawPlots());

  // perf probe, only with ?perf=1: times one synchronous redraw of every plot
  if (new URLSearchParams(window.location.search).has('perf')) {
    window.__cvpState = state;
    window.__cvpRedraw = () => {
      const began = performance.now();
      for (const plot of plots) drawPlot(plot);
      return performance.now() - began;
    };
  }

  syncThresholdControls();
  boot().then((meta) => {
    if (meta && params.get('sample') !== null) {
      $('cve-text').value = SAMPLE.join('\n');
      rankCurrent();
    }
  });

  // The page has started, every import has run: site/start.js may forget its
  // one reload.
  window.__cvequeStart?.started();
}

// the table needs an id for the invoker commands
$('table-body').closest('table').id = 'results-table';

init();
