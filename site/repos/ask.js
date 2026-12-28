// Asking GitHub and OSV about repos: the asks and the answers, no DOM, no page.
// fetch comes in as a parameter; a repo whose ask failed never looks like a
// repo without CVEs: it says why in notes.

import {
  fromSbom,
  isPackageFile,
  readPackageFile,
  mergePackages,
  unreadLists,
  unreadNote,
  unreadSentence,
} from './packages.js';

const GITHUB_API = 'https://api.github.com';
const CUT_NOTE = 'GitHub cut the file list short; some package files may be unread.';
const RAW_BASE = 'https://raw.githubusercontent.com';
const OSV_API = 'https://api.osv.dev';
const GITHUB_PARALLEL = 4; // the GitHub asks, at most 4 at a time
const FILE_PARALLEL = 6; // the files of one repo, at most 6 at a time
const OSV_PARALLEL = 3; // the OSV batches, at most 3 at a time
const DETAIL_PARALLEL = 10; // the advisory details, at most 10 at a time
const MAX_REPOS = 50;
const MAX_FILES = 60; // package files and go.mod files of one repo
const MAX_FILE_BYTES = 5 * 1024 * 1024;
const OSV_BATCH = 500; // questions in one ask
const MAX_PAGES = 20; // pages for one question
const MAX_CACHE = 100; // the repo states of the session
const repoCache = new Map();
const advisoryCache = new Map();
// The full answers of the session, by repo key: the last result of every repo
// that was read in full or in part, so a page can show the results of a check
// again without asking anyone.
const answerCache = new Map();
// An advisory id goes into an address only when it looks like one.
const ADVISORY_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,80}$/;
const SHA_RE = /^[0-9a-f]{40}$/i;
const COMMIT_STATES = { 404: 'not-found', 422: 'no-ref', 409: 'no-packages' };

function abortError() {
  const err = new Error('The ask was stopped.');
  err.name = 'AbortError';
  return err;
}

// The one catch of the asks: an abort is thrown on, the rest to the caller.
function rethrowAbort(err) {
  if (err && err.name === 'AbortError') throw err;
}

// The one sleep of the module: real time, and the signal stops it at once.
function defaultSleep(ms, signal) {
  return new Promise((resolve, reject) => {
    const stop = () => {
      clearTimeout(timer);
      if (signal) signal.removeEventListener('abort', onAbort);
    };
    const onAbort = () => {
      stop();
      reject(abortError());
    };
    if (signal && signal.aborted) return reject(abortError());
    const timer = setTimeout(() => {
      stop();
      resolve();
    }, ms);
    if (signal) signal.addEventListener('abort', onAbort);
  });
}

function enc(part) {
  return encodeURIComponent(String(part));
}

function repoUrl(repo) {
  return GITHUB_API + '/repos/' + enc(repo.owner) + '/' + enc(repo.name);
}

// The one ask of the module: the fetch options stand here once, and the answer
// comes as { status, headers, text, json }. A broken JSON reads as no answer.
async function ask(ctx, url, init) {
  ctx.guard();
  const answer = await ctx.fetch(url, Object.assign({}, init, {
    credentials: 'omit',
    referrerPolicy: 'no-referrer',
    cache: 'default',
    signal: ctx.signal || undefined,
  }));
  ctx.guard();
  const text = await answer.text();
  ctx.guard();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    json = null;
  }
  return { status: answer.status, headers: answer.headers, text, json };
}

function headerOf(answer, name) {
  if (!answer || !answer.headers || typeof answer.headers.get !== 'function') return null;
  const value = answer.headers.get(name);
  return typeof value === 'string' ? value : null;
}

// 403 or 429 with the header x-ratelimit-remaining: 0 is the limit;
// x-ratelimit-reset is seconds, the text an ISO date.
function isRateLimit(answer) {
  if (answer.status !== 403 && answer.status !== 429) return false;
  return String(headerOf(answer, 'x-ratelimit-remaining') || '').trim() === '0';
}

function limitUntilText(answer) {
  const reset = headerOf(answer, 'x-ratelimit-reset');
  const seconds = reset === null ? NaN : Number(reset);
  if (!Number.isFinite(seconds) || seconds <= 0) return null;
  return new Date(seconds * 1000).toISOString();
}

// The one retry: `run` is tried again after each wait while `worth` says the
// answer is no good. A failure is thrown out when the waits are used up.
async function askUntil(ctx, run, waits, worth) {
  for (let attempt = 0; ; attempt++) {
    ctx.guard();
    let answer = null;
    let failure = null;
    try {
      answer = await run();
    } catch (err) { rethrowAbort(err); failure = err || new Error('The ask failed.'); }
    if (!worth(failure, answer) || attempt >= waits.length) {
      if (failure) throw failure;
      return answer;
    }
    await ctx.sleep(waits[attempt], ctx.signal);
  }
}

// The one place that sees the GitHub limit: a limit answer stops the asks of
// this run and stands in ctx.limited; the ask that met it gives null, and so
// does an ask that was not made at all.
async function githubGet(ctx, url, init) {
  if (ctx.limited) return null;
  const answer = await askUntil(ctx, () => ask(ctx, url, init), [1000], (failure, a) => {
    if (failure) return true;
    return !isRateLimit(a) && (a.status === 403 || a.status === 429 || a.status >= 500);
  });
  if (isRateLimit(answer)) {
    ctx.limited = ctx.limited || { until: limitUntilText(answer) };
    return null;
  }
  return answer;
}

// The OSV waits of the task: twice more after 1 s and 3 s.
function worthOsv(failure, answer) {
  return failure !== null || !answer || answer.status !== 200 || answer.json === null;
}

// The slots run `worker(slot)` with at most `parallel` at a time. An abort
// stops everything at once and is thrown out; any other failure stops the run
// but is not thrown (checkRepos never rejects except with an AbortError).
async function runPool(ctx, count, parallel, worker) {
  let next = 0;
  let failure = null;
  const runners = [];
  for (let r = 0; r < Math.min(parallel, count); r++) {
    runners.push((async () => {
      while (!failure) {
        const slot = next++;
        if (slot >= count) return;
        try {
          await worker(slot);
        } catch (err) {
          failure = failure || err || new Error('The run failed.');
          return;
        }
      }
    })());
  }
  await Promise.all(runners);
  if (failure && failure.name === 'AbortError') throw failure;
}

function resultBase(repo) {
  return {
    key: repo.key, owner: repo.owner, name: repo.name, ref: repo.ref === undefined ? null : repo.ref,
    sha: null, status: null, packages: [], noVersion: 0, notes: [], limitUntil: null, findings: [],
  };
}

function failRepo(result, note) {
  result.status = 'failed';
  result.notes.push(note);
}

function markLimit(result, ctx) {
  result.status = 'limit';
  result.limitUntil = ctx.limited.until;
}

// The one place that turns a state into notes: a repo that was not checked
// completely says so once, and is no longer clean.
function markNotChecked(result, unchecked, commitFailed) {
  if (unchecked > 0) result.notes.push(unchecked + (unchecked === 1 ? ' package could not be checked' : ' packages could not be checked'));
  if (commitFailed) result.notes.push('The project itself could not be checked');
  if ((unchecked > 0 || commitFailed) && (result.status === 'ok' || result.status === 'no-packages')) result.status = 'partial';
}

function depthOf(path) {
  return path.split('/').length - 1;
}

// The file list of the repo at one ref: { ok, tree, truncated }, or { ok: false }
// with limited, notFound or empty. The tree of every ask is kept in ctx.trees
// by repo key, so the step of the file names never asks twice: null stands for
// an ask that was made and gave no tree, an empty tree for a repo with none.
async function getTree(ctx, repo, ref) {
  let answer;
  try {
    answer = await githubGet(ctx, repoUrl(repo) + '/git/trees/' + enc(ref) + '?recursive=1');
  } catch (err) { rethrowAbort(err); return { ok: false }; }
  if (!answer) {
    ctx.trees.set(repo.key, null);
    return { ok: false, limited: true };
  }
  if (answer.status === 404) {
    ctx.trees.set(repo.key, null);
    return { ok: false, notFound: true };
  }
  if (answer.status === 409) {
    ctx.trees.set(repo.key, { tree: [], truncated: false });
    return { ok: false, empty: true };
  }
  if (answer.status !== 200 || !answer.json || !Array.isArray(answer.json.tree)) {
    ctx.trees.set(repo.key, null);
    return { ok: false };
  }
  const tree = { tree: answer.json.tree, truncated: answer.json.truncated === true };
  ctx.trees.set(repo.key, tree);
  return { ok: true, tree: tree.tree, truncated: tree.truncated };
}

// One file of the tree from raw.githubusercontent.com, which does not count
// against the limit: { ok, text } or { ok: false, missing }.
async function getRawFile(ctx, repo, ref, path) {
  const url = RAW_BASE + '/' + enc(repo.owner) + '/' + enc(repo.name) + '/' + enc(ref) + '/' + String(path).split('/').map(enc).join('/');
  let answer;
  try {
    answer = await ask(ctx, url);
  } catch (err) { rethrowAbort(err); return { ok: false }; }
  if (answer.status !== 200) return { ok: false, missing: answer.status === 404 };
  return { ok: true, text: answer.text };
}

// One tree entry as a package list, or the note that says why it is none.
async function readOneFile(ctx, repo, ref, entry) {
  if (typeof entry.size === 'number' && entry.size > MAX_FILE_BYTES) {
    return { note: 'The file ' + entry.path + ' is over 5 MB and was not read.' };
  }
  const file = await getRawFile(ctx, repo, ref, entry.path);
  if (!file.ok) return { note: 'The file ' + entry.path + (file.missing ? ' was not found.' : ' could not be read.') };
  const read = readPackageFile(entry.path, file.text);
  if (read.error) return { note: 'The file ' + entry.path + ' could not be read.' };
  return { packages: read.packages };
}

// Read the package files of the tree at `ref`: the blobs isPackageFile knows,
// at most 60, each at most 5 MB, shallow paths first, read 6 at a time and kept
// in the order of the tree. Every cut says what it cut in a note.
async function readPackageFiles(ctx, repo, result, ref) {
  const tree = await getTree(ctx, repo, ref);
  if (!tree.ok) {
    if (tree.limited) markLimit(result, ctx);
    else if (tree.empty) result.status = 'no-packages';
    else if (tree.notFound && ref === 'HEAD') result.status = 'not-found';
    else failRepo(result, 'The file list of GitHub could not be read.');
    return;
  }
  if (tree.truncated) result.notes.push(CUT_NOTE);
  const blobs = tree.tree.filter((entry) => entry && entry.type === 'blob' && isPackageFile(entry.path));
  blobs.sort((a, b) => depthOf(a.path) - depthOf(b.path));
  let chosen = blobs;
  if (blobs.length > MAX_FILES) {
    result.notes.push(blobs.length + ' package files were found and only the ' + MAX_FILES + ' shallowest were read.');
    chosen = blobs.slice(0, MAX_FILES);
  }
  const out = new Array(chosen.length);
  await runPool(ctx, chosen.length, FILE_PARALLEL, async (slot) => {
    out[slot] = await readOneFile(ctx, repo, ref, chosen[slot]);
  });
  const lists = [];
  for (const item of out) {
    if (item.note) result.notes.push(item.note);
    else lists.push(item.packages);
  }
  result.packages = mergePackages(lists);
  result.status = result.notes.length > 0 ? 'partial' : result.packages.length > 0 ? 'ok' : 'no-packages';
}

// The go.mod files of the tree at HEAD that isPackageFile accepts, at most 60:
// { ok, packages, unsure }, or { ok: false, limited }. A file that could not be
// read, a truncated tree or a cut leave the Go packages unsure.
async function readGoMods(ctx, repo) {
  const tree = await getTree(ctx, repo, 'HEAD');
  if (!tree.ok) return { ok: false, limited: !!tree.limited };
  const paths = [];
  for (const entry of tree.tree) {
    if (!entry || entry.type !== 'blob' || !isPackageFile(entry.path)) continue;
    const parts = String(entry.path).split('/');
    if (String(parts[parts.length - 1]).toLowerCase() !== 'go.mod') continue;
    paths.push(entry.path);
  }
  let cut = false;
  if (paths.length > MAX_FILES) {
    paths.length = MAX_FILES;
    cut = true;
  }
  const lists = [];
  for (const path of paths) {
    const file = await getRawFile(ctx, repo, 'HEAD', path);
    if (!file.ok) return { ok: false };
    const read = readPackageFile(path, file.text);
    if (read.error) return { ok: false };
    lists.push(read.packages);
  }
  return { ok: true, packages: mergePackages(lists), unsure: tree.truncated || cut };
}

// The file names of the package lists a repo holds but the page cannot read
// (task 108). The tree stands in ctx.trees when the first step read it; else
// one more question, the tree at HEAD, comes here, after the lists of all
// repos of the run are read, so the limit never costs a repo its packages.
// When the limit or an error stops that question the packages stay and the
// repo says the file list was not read. A tree that was asked in the first
// step and failed stands as null: it is not asked twice, and the repo of it
// is already partial with a reason of its own. Pure over the tree and the
// packages it adds the notes and the state.
async function nameUnreadLists(ctx, repo, result) {
  // undefined: no tree was asked yet, one more question comes; null: the tree
  // was asked in the first step and failed; else the tree stands
  const held = ctx.trees.get(repo.key);
  let tree = held;
  if (held === undefined) {
    const asked = await getTree(ctx, repo, 'HEAD');
    if (asked.empty) return; // a repo with no files holds no lists
    // the limit or an error stopped the question, or it was never made: the
    // page does not know which lists the repo holds, so the repo says so and
    // never looks finished
    if (!asked.ok) {
      result.notes.push("Other package lists may exist: GitHub's file list was not read.");
      result.status = 'partial';
      return;
    }
    tree = { tree: asked.tree, truncated: asked.truncated };
  }
  if (tree === null) return;
  if (tree.truncated) {
    if (!result.notes.includes(CUT_NOTE)) result.notes.push(CUT_NOTE);
    if (result.status === 'ok') result.status = 'partial';
  }
  const paths = [];
  for (const entry of tree.tree) {
    if (entry && entry.type === 'blob' && typeof entry.path === 'string' && entry.path !== '') paths.push(entry.path);
  }
  const groups = unreadLists(paths, result.packages);
  if (!groups.length) return;
  if (result.status === 'no-packages') {
    // the repo holds lists and no packages at all: it names them and stays
    // the state it is, so the row says the truth, never "No package list found"
    result.notes.push(unreadSentence(groups));
    return;
  }
  // a repo that is partial only because of these lists is kept in the session
  // like an ok one; any other note stands beside it and is asked again
  if (result.status === 'ok' && result.notes.length === 0) result.unreadOnly = true;
  result.notes.push(unreadNote(groups));
  result.status = 'partial';
}

// The Go packages of the go.mod files win, in the place of the SBOM entry they
// answer to; a Go package only GitHub's list has stays as it is, matched
// without upper and lower case. The files of every entry stay.
function mergeGoLists(sbomPackages, goModPackages) {
  const goKey = (pkg) => pkg.ecosystem + '\u0000' + pkg.name.toLowerCase() + '\u0000' + (pkg.version === null ? '' : pkg.version);
  const byKey = new Map();
  for (const pkg of goModPackages) byKey.set(goKey(pkg), pkg);
  const out = [];
  const exact = new Set();
  const push = (entry) => {
    const key = entry.ecosystem + '\u0000' + entry.name + '\u0000' + (entry.version === null ? '' : entry.version);
    if (exact.has(key)) return;
    exact.add(key);
    const files = Array.isArray(entry.files) ? entry.files.slice() : typeof entry.file === 'string' && entry.file !== '' ? [entry.file] : [];
    out.push({ ecosystem: entry.ecosystem, name: entry.name, version: entry.version, files });
  };
  for (const pkg of sbomPackages) push((pkg.ecosystem === 'Go' && byKey.get(goKey(pkg))) || pkg);
  for (const pkg of goModPackages) push(pkg);
  return out;
}

// One repo without a ref: the SBOM first; on 404 or when it holds no package,
// the files at HEAD. A Go package in the SBOM is checked against the go.mod
// files, for GitHub writes Go names in lower case.
async function askNoRef(ctx, repo, result) {
  let sbom;
  try {
    sbom = await githubGet(ctx, repoUrl(repo) + '/dependency-graph/sbom');
  } catch (err) { rethrowAbort(err); failRepo(result, 'The SBOM ask of GitHub failed.'); return; }
  if (!sbom) return markLimit(result, ctx); // the limit stands: this repo was not read
  if (sbom.status === 200) {
    const parsed = sbom.json !== null ? fromSbom(sbom.json) : { packages: [] };
    if (parsed.packages.length > 0) {
      // GitHub's own list gave the packages: the result carries the mark, so
      // the page can say that the list also counts test and example folders
      //. A result read from the files carries nothing new.
      result.source = 'github';
      if (!parsed.packages.some((pkg) => pkg.ecosystem === 'Go')) {
        result.packages = mergePackages([parsed.packages]);
      } else {
        const go = await readGoMods(ctx, repo);
        if (go.ok && !go.unsure) {
          result.packages = mergeGoLists(parsed.packages, go.packages);
        } else {
          result.notes.push('Go packages could not be checked for sure');
          result.status = 'partial';
          result.packages = mergePackages([parsed.packages]);
          if (go.limited) result.limitUntil = ctx.limited.until;
        }
      }
      if (result.status === null) result.status = 'ok';
      return;
    }
  } else if (sbom.status !== 404) {
    failRepo(result, 'The SBOM ask of GitHub failed.');
    return;
  }
  await readPackageFiles(ctx, repo, result, 'HEAD'); // 404 or no package: the files at HEAD
}

// One repo with a ref: the commits ask gives the plain sha, then the tree at
// the sha and its package files.
async function askWithRef(ctx, repo, result) {
  let answer;
  try {
    answer = await githubGet(ctx, repoUrl(repo) + '/commits/' + enc(repo.ref), { headers: { Accept: 'application/vnd.github.sha' } });
  } catch (err) { rethrowAbort(err); failRepo(result, 'The commit ask of GitHub failed.'); return; }
  if (!answer) return markLimit(result, ctx);
  const state = COMMIT_STATES[answer.status];
  if (state) {
    result.status = state;
    return;
  }
  if (answer.status !== 200) return failRepo(result, 'The commit ask of GitHub failed.');
  const sha = answer.text.trim();
  if (!SHA_RE.test(sha)) return failRepo(result, 'GitHub answered no plain sha.');
  result.sha = sha;
  await readPackageFiles(ctx, repo, result, sha);
}

// The questions of all repos: every different (ecosystem, name, version) is one
// package question, and every different sha is a question of its own (the
// commit stands alone: OSV refuses it with a package); a package without a
// version is not asked, it is counted in noVersion. A question is checked when
// its last page was read.
function collectQuestions(results) {
  const questions = [];
  const commits = [];
  const byKey = new Map();
  const bySha = new Map();
  for (let i = 0; i < results.length; i++) {
    const result = results[i];
    let noVersion = 0;
    for (const pkg of result.packages) {
      if (pkg.version === null) {
        noVersion++;
        continue;
      }
      const key = pkg.ecosystem + '\u0000' + pkg.name + '\u0000' + pkg.version;
      if (!byKey.has(key)) {
        byKey.set(key, { ecosystem: pkg.ecosystem, name: pkg.name, version: pkg.version, answers: [], checked: false });
        questions.push(byKey.get(key));
      }
    }
    result.noVersion = noVersion;
    if (result.sha && !bySha.has(result.sha)) {
      bySha.set(result.sha, { commit: result.sha, answers: [], checked: false });
      commits.push(bySha.get(result.sha));
    }
  }
  return { questions, commits, byKey, bySha };
}

function questionEntry(question, pageToken) {
  const entry = question.commit
    ? { commit: question.commit }
    : { package: { name: question.name, ecosystem: question.ecosystem }, version: question.version };
  if (pageToken) entry.page_token = pageToken;
  return entry;
}

// One batch of questions, paged. A 400 answer splits the batch into two halves
// and asks each on its own, down to one question; a single question that still
// gets 400 is not checked. An answer whose results hold another count than the
// questions is a failed answer: the batch is then not checked.
async function runBatch(ctx, items, ids) {
  for (;;) {
    ctx.guard();
    const sending = items.filter((item) => !item.done);
    if (sending.length === 0) return;
    const body = JSON.stringify({ queries: sending.map((item) => questionEntry(item.question, item.pageToken)) });
    let answer = null;
    try {
      answer = await askUntil(
        ctx,
        () => ask(ctx, OSV_API + '/v1/querybatch', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body }),
        [1000, 3000],
        (failure, a) => (failure ? true : a.status === 400 ? false : a.status !== 200 || a.json === null)
      );
    } catch (err) { rethrowAbort(err); answer = null; }
    if (answer && answer.status === 400) {
      if (sending.length === 1) {
        sending[0].done = true; // not checked: OSV does not like this question
        continue;
      }
      const half = Math.ceil(sending.length / 2);
      await runBatch(ctx, sending.slice(0, half), ids);
      await runBatch(ctx, sending.slice(half), ids);
      return;
    }
    const json = answer && answer.status === 200 ? answer.json : null;
    const rows = json && Array.isArray(json.results) && json.results.length === sending.length ? json.results : null;
    if (!rows) {
      for (const item of sending) item.done = true; // a failed answer: not checked
      continue;
    }
    for (let i = 0; i < sending.length; i++) {
      const item = sending[i];
      const row = rows[i];
      const vulns = row && Array.isArray(row.vulns) ? row.vulns : [];
      item.question.answers.push(vulns);
      for (const vuln of vulns) {
        const id = vuln && vuln.id;
        if (typeof id === 'string' && ADVISORY_ID_RE.test(id)) ids.add(id);
      }
      item.pages++;
      const token = row && typeof row.next_page_token === 'string' && row.next_page_token !== '' ? row.next_page_token : null;
      if (!token) {
        item.done = true;
        item.question.checked = true; // the last page was read
      } else if (item.pages >= MAX_PAGES) {
        item.done = true; // paging over 20 pages: stop, not checked
      } else {
        item.pageToken = token;
      }
    }
  }
}

// The questions in batches of 500, at most 3 batches at a time.
async function askOsvQuestions(ctx, questions, ids) {
  const batches = [];
  for (let i = 0; i < questions.length; i += OSV_BATCH) batches.push(questions.slice(i, i + OSV_BATCH));
  let done = 0;
  await runPool(ctx, batches.length, OSV_PARALLEL, async (slot) => {
    const batch = batches[slot];
    await runBatch(ctx, batch.map((question) => ({ question, pageToken: null, pages: 0, done: false })), ids);
    for (let i = 0; i < batch.length; i++) {
      done++;
      if (ctx.onProgress) ctx.onProgress({ step: 'osv', done, total: questions.length });
    }
  });
}

// The CVE ids of an advisory: its own id and its aliases that look like a CVE
// id, upper case, each once.
function cvesOfId(id, aliases) {
  const out = [];
  const add = (text) => {
    if (typeof text !== 'string' || !/^CVE-\d{4}-\d{4,19}$/i.test(text.trim())) return;
    const upper = text.trim().toUpperCase();
    if (out.indexOf(upper) === -1) out.push(upper);
  };
  add(id);
  if (Array.isArray(aliases)) for (const alias of aliases) add(alias);
  return out;
}

// The details of the ids: GET vulns/{id} once per id, 10 at a time, kept for
// the session. An id stays in `failedIds` until its answer was read.
async function askOsvDetails(ctx, ids, failedIds) {
  const list = [];
  for (const id of ids) {
    if (advisoryCache.has(id)) continue;
    list.push(id);
    failedIds.add(id);
  }
  let done = 0;
  await runPool(ctx, list.length, DETAIL_PARALLEL, async (slot) => {
    const id = list[slot];
    let answer = null;
    try {
      answer = await askUntil(ctx, () => ask(ctx, OSV_API + '/v1/vulns/' + enc(id)), [1000, 3000], worthOsv);
    } catch (err) { rethrowAbort(err); }
    const json = answer && answer.status === 200 ? answer.json : null;
    const ok = json && typeof json === 'object';
    // a withdrawn advisory is left out: never asked again, never kept
    if (ok && !json.withdrawn) {
      advisoryCache.set(id, {
        id, cves: cvesOfId(id, json.aliases), malware: id.slice(0, 4) === 'MAL-',
        summary: typeof json.summary === 'string' ? json.summary : null,
        affected: Array.isArray(json.affected) ? json.affected : [],
      });
    }
    if (ok) failedIds.delete(id);
    done++;
    if (ctx.onProgress) ctx.onProgress({ step: 'details', done, total: list.length });
  });
}

// The states already asked stay in the session; an ok state is kept, and a
// partial state that is partial only because of the unread package lists
// (task 108), and at most 100 of them.
function cacheGet(key) {
  const hit = repoCache.get(key);
  if (hit === undefined) return null;
  repoCache.delete(key);
  repoCache.set(key, hit);
  return hit;
}

function cachePut(key, result) {
  if (repoCache.size >= MAX_CACHE) {
    const oldest = repoCache.keys().next();
    if (!oldest.done) repoCache.delete(oldest.value);
  }
  repoCache.set(key, Object.assign({}, result, { notes: result.notes.slice(), findings: [] }));
}

// The ids of one question worth keeping, and whether a detail of them failed.
// An odd id is refused; a withdrawn id says nothing.
function idsOf(question, failedIds, advisories) {
  const ids = [];
  let bad = false;
  for (const vulns of question.answers) {
    for (const vuln of vulns) {
      const id = vuln && vuln.id;
      if (typeof id !== 'string' || !ADVISORY_ID_RE.test(id)) continue;
      if (failedIds.has(id)) bad = true;
      else if (advisories.has(id)) ids.push(id);
    }
  }
  return { ids, bad };
}

// checkRepos(repos, { fetch, signal, onProgress, sleep }) asks GitHub and OSV
// about the repos and resolves to { repos, advisories }: one result per asked
// repo, in the same order. It never rejects except with an AbortError; a repo
// that was not checked completely says so in notes and is never clean.
export async function checkRepos(repos, options) {
  const opts = options || {};
  if (typeof opts.fetch !== 'function') throw new TypeError('checkRepos needs a fetch.');
  const ctx = {
    fetch: opts.fetch, signal: opts.signal || null, limited: null, results: null,
    trees: new Map(),
    sleep: typeof opts.sleep === 'function' ? opts.sleep : defaultSleep,
    onProgress: typeof opts.onProgress === 'function' ? opts.onProgress : null,
    guard() { if (ctx.signal && ctx.signal.aborted) throw abortError(); },
  };

  // the list: the first 50 are asked, the rest are too-many
  const list = Array.isArray(repos) ? repos : [];
  const results = new Array(list.length);
  for (let i = 0; i < list.length; i++) {
    results[i] = i >= MAX_REPOS ? Object.assign(resultBase(list[i]), { status: 'too-many' }) : null;
  }
  ctx.results = results;

  // the GitHub step: the states already asked are not asked again
  const toAsk = [];
  for (let i = 0; i < list.length && i < MAX_REPOS; i++) {
    const hit = cacheGet(list[i].key);
    if (hit) {
      results[i] = Object.assign({}, hit, { notes: hit.notes.slice(), findings: [] });
      continue;
    }
    toAsk.push(i);
  }
  let githubDone = 0;
  await runPool(ctx, toAsk.length, GITHUB_PARALLEL, async (slot) => {
    const index = toAsk[slot];
    const repo = list[index];
    let result;
    if (ctx.limited) {
      // the limit stands for this run: the repos not asked yet are limit
      result = Object.assign(resultBase(repo), { status: 'limit', limitUntil: ctx.limited.until });
    } else {
      result = resultBase(repo);
      try {
        if (repo.ref === null || repo.ref === undefined) await askNoRef(ctx, repo, result);
        else await askWithRef(ctx, repo, result);
      } catch (err) { rethrowAbort(err); failRepo(result, 'The ask of GitHub failed.'); }
    }
    results[index] = result;
    githubDone++;
    if (ctx.onProgress) ctx.onProgress({ step: 'github', done: githubDone, total: toAsk.length });
  });

  // The file names of the package lists (task 108): after the lists of all
  // repos of this run are read, so ten repos never lose their packages because
  // of the file names of the first nine. The step counts as GitHub: the
  // progress line and the Stop go on working.
  const toName = [];
  for (const index of toAsk) {
    const result = results[index];
    if (!result) continue;
    if (result.status !== 'ok' && result.status !== 'partial' && result.status !== 'no-packages') continue;
    // A no-packages repo that never read a tree (the 409 of the commits ask)
    // is terminal: it holds no packages and no file list, so there is nothing
    // to name and nothing to ask. Every other no-packages repo read its tree
    // in the first step and is named from it.
    if (result.status === 'no-packages' && !ctx.trees.has(list[index].key)) continue;
    toName.push({ repo: list[index], result });
  }
  let named = 0;
  await runPool(ctx, toName.length, GITHUB_PARALLEL, async (slot) => {
    const item = toName[slot];
    await nameUnreadLists(ctx, item.repo, item.result);
    named++;
    if (ctx.onProgress) ctx.onProgress({ step: 'github', done: named, total: toName.length });
  });

  // The states of this run stay in the session: an ok state, and a partial
  // state that is partial only because of the unread package lists, so it is
  // not asked again; a partial state of any other kind is asked again, as today.
  for (const index of toAsk) {
    const result = results[index];
    if (!result) continue;
    if (result.status === 'ok' || (result.status === 'partial' && result.unreadOnly === true)) {
      cachePut(result.key, result);
    }
  }

  // the OSV step: the questions, then the details of the ids. An unexpected
  // error leaves nothing checked, so no repo may then look clean.
  const collected = collectQuestions(results);
  const all = collected.questions.concat(collected.commits);
  const ids = new Set();
  const failedIds = new Set();
  try {
    await askOsvQuestions(ctx, all, ids);
    await askOsvDetails(ctx, ids, failedIds);
  } catch (err) { rethrowAbort(err); for (const question of all) question.checked = false; }

  // the findings, and the one note of every repo that was not checked
  const advisories = new Map();
  for (const [id, entry] of advisoryCache) {
    if (ids.has(id)) advisories.set(id, entry);
  }
  for (let i = 0; i < results.length; i++) {
    const result = results[i];
    const findings = [];
    let unchecked = 0;
    let commitFailed = false;
    // the packages of the repo, then the question of the project itself
    const slots = [];
    for (const pkg of result.packages) {
      if (pkg.version === null) continue;
      slots.push({ question: collected.byKey.get(pkg.ecosystem + '\u0000' + pkg.name + '\u0000' + pkg.version), own: false, pkg });
    }
    if (result.sha) slots.push({ question: collected.bySha.get(result.sha), own: true, pkg: null });
    for (const slot of slots) {
      // nothing that was not answered may look clean
      const question = slot.question && slot.question.checked ? slot.question : null;
      const taken = question ? idsOf(question, failedIds, advisories) : { ids: [], bad: true };
      if (taken.bad) {
        if (slot.own) commitFailed = true;
        else unchecked++;
      }
      for (const id of taken.ids) {
        findings.push(
          slot.own
            ? { ecosystem: null, name: result.owner + '/' + result.name, version: result.ref, files: [], own: true, advisory: id }
            : { ecosystem: slot.pkg.ecosystem, name: slot.pkg.name, version: slot.pkg.version, files: slot.pkg.files, own: false, advisory: id }
        );
      }
    }
    result.findings = findings;
    markNotChecked(result, unchecked, commitFailed);
  }

  // The answers of this run stay in the session: a result that gave no answer
  // (failed or limit, without flaws) never takes the place of a kept one.
  for (let i = 0; i < results.length; i++) {
    const result = results[i];
    if (!result) continue;
    if (result.status !== 'ok' && result.status !== 'partial') continue;
    keepAnswer(result.key, result);
  }

  return { repos: results, advisories };
}

// The full answer of one repo, kept for the session; the oldest leaves first
// when the cap is reached, as the states of the session do.
function keepAnswer(key, result) {
  if (answerCache.size >= MAX_CACHE && !answerCache.has(key)) {
    const oldest = answerCache.keys().next();
    if (!oldest.done) answerCache.delete(oldest.value);
  }
  answerCache.set(key, result);
}

/**
 * keptCheck(repos) gives the full answers of the session for these repos: the
 * kept result of every one, with the advisories the session holds for their
 * findings, in the shape the results screen takes. null when the list is empty
 * or the session does not hold every repo of it. Pure over the session's own
 * memory; it asks nobody.
 */
export function keptCheck(repos) {
  const list = Array.isArray(repos) ? repos : [];
  if (!list.length) return null;
  const out = [];
  const advisories = new Map();
  for (const repo of list) {
    const hit = repo && typeof repo.key === 'string' ? answerCache.get(repo.key) : null;
    if (!hit) return null;
    out.push(hit);
    for (const finding of hit.findings || []) {
      const advisory = advisoryCache.get(finding.advisory);
      if (advisory) advisories.set(finding.advisory, advisory);
    }
  }
  return { repos: out, advisories };
}