// The asks: a small fake fetch records what was asked and answers it; a fake
// sleep means no test waits and no test touches the network. Every repo here
// has its own owner, for the session keeps the states it has asked.
import test from 'node:test';
import assert from 'node:assert/strict';
import { checkRepos } from '../site/repos/ask.js';

const OSV_QUERY = 'https://api.osv.dev/v1/querybatch';
const OSV_VULNS = 'https://api.osv.dev/v1/vulns/';

function abortErr() {
  const err = new Error('The ask was stopped.');
  err.name = 'AbortError';
  return err;
}

// The sleep of the tests: it never waits.
const noWait = () => Promise.resolve();

// One answer of the fake fetch: a status, a body (text or JSON) and headers.
function answer(status, body, headers) {
  const lower = {};
  if (headers) {
    for (const key of Object.keys(headers)) lower[key.toLowerCase()] = String(headers[key]);
  }
  const text = typeof body === 'string' ? body : JSON.stringify(body);
  return {
    status,
    headers: {
      get(name) {
        const value = lower[String(name).toLowerCase()];
        return value === undefined ? null : value;
      },
    },
    text: async () => text,
  };
}

// The fake fetch: every ask is recorded and answered by the first rule that
// takes it; when no rule takes it, the answer is 404. A rule may answer with a
// promise (the gate of the limit test).
function fakeFetch(rules) {
  const calls = [];
  const fetchFn = async (url, init) => {
    calls.push({ url, init, method: init && init.method ? init.method : 'GET' });
    for (const rule of rules) {
      const hit = await rule(url, init, calls.length);
      if (hit) return hit;
    }
    return answer(404, { message: 'Not found' });
  };
  return { fetch: fetchFn, calls };
}

function urls(calls) {
  return calls.map((call) => call.url);
}

// A repo entry, the shape readRepoLines gives.
function repo(owner, name, ref) {
  const key = ref === undefined || ref === null ? owner + '/' + name : owner + '/' + name + '@' + ref;
  return { owner, name, ref: ref === undefined ? null : ref, key, line: key };
}

// The SBOM body of purl locators.
function sbomBody(locators) {
  return {
    sbom: {
      packages: locators.map((referenceLocator) => ({
        externalRefs: [{ referenceType: 'purl', referenceLocator }],
      })),
    },
  };
}

// A rule answering the SBOM ask of one repo with packages.
function sbomOf(owner, locators) {
  return (url) => (url === 'https://api.github.com/repos/' + owner + '/repo/dependency-graph/sbom' ? answer(200, sbomBody(locators)) : null);
}

// A rule answering the tree ask of one repo with an empty tree: the repo was
// read, its file names hold no unread list, and no new question is made
// (task 108 asks the tree of every repo whose SBOM gave the packages).
function emptyTreeOf(owner) {
  return (url) =>
    url === 'https://api.github.com/repos/' + owner + '/repo/git/trees/HEAD?recursive=1'
      ? answer(200, { tree: [], truncated: false })
      : null;
}

// The OSV answer of empty questions: one row per query, no vulns.
function osvEmpty() {
  return (url, init) => {
    if (url !== OSV_QUERY) return null;
    let body = null;
    try {
      body = JSON.parse(init.body);
    } catch {
      body = null;
    }
    const queries = body && Array.isArray(body.queries) ? body.queries : [];
    return answer(200, { results: queries.map(() => ({ vulns: [] })) });
  };
}

// The OSV answer of one fixed list of vuln ids, for every question.
function osvVulns(ids) {
  return (url, init) => {
    if (url !== OSV_QUERY) return null;
    let body = null;
    try {
      body = JSON.parse(init.body);
    } catch {
      body = null;
    }
    const queries = body && Array.isArray(body.queries) ? body.queries : [];
    return answer(200, { results: queries.map(() => ({ vulns: ids.map((id) => ({ id })) })) });
  };
}

// The detail answers: id -> body, or null for a failed ask, or 'withdrawn'.
function osvDetails(details) {
  return (url) => {
    if (!url.startsWith(OSV_VULNS)) return null;
    const id = decodeURIComponent(url.slice(OSV_VULNS.length));
    if (!Object.prototype.hasOwnProperty.call(details, id)) return answer(404, { message: 'no such advisory' });
    const body = details[id];
    if (body === null) return answer(500, { message: 'failed' });
    return answer(200, body);
  };
}

function treeBlob(path, size) {
  return { path, type: 'blob', size: size === undefined ? 100 : size };
}

// ---------------------------------------------------------------------------
// the states of a repo
// ---------------------------------------------------------------------------

test('an ok repo without a ref: the SBOM gives the packages', async () => {
  const { fetch, calls } = fakeFetch([
    sbomOf('ok0', ['pkg:npm/left-pad@1.0.0', 'pkg:pypi/django']),
    emptyTreeOf('ok0'),
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('ok0', 'repo')], { fetch, sleep: noWait });
  assert.equal(out.repos.length, 1);
  const result = out.repos[0];
  assert.equal(result.status, 'ok');
  assert.equal(result.key, 'ok0/repo');
  assert.equal(result.owner, 'ok0');
  assert.equal(result.name, 'repo');
  assert.equal(result.ref, null);
  assert.equal(result.sha, null);
  assert.deepEqual(result.packages, [
    { ecosystem: 'npm', name: 'left-pad', version: '1.0.0', files: [] },
    { ecosystem: 'PyPI', name: 'django', version: null, files: [] },
  ]);
  assert.equal(result.noVersion, 1);
  assert.deepEqual(result.notes, []);
  assert.equal(result.limitUntil, null);
  assert.deepEqual(result.findings, []);
  // three asks: the SBOM, the tree of the file names (task 108), and the OSV
  // question of the one package with a version
  assert.equal(calls.length, 3);
  assert.equal(calls[0].url, 'https://api.github.com/repos/ok0/repo/dependency-graph/sbom');
  assert.equal(calls[1].url, 'https://api.github.com/repos/ok0/repo/git/trees/HEAD?recursive=1');
  assert.equal(calls[2].url, OSV_QUERY);
  const body = JSON.parse(calls[2].init.body);
  assert.deepEqual(body.queries, [{ package: { name: 'left-pad', ecosystem: 'npm' }, version: '1.0.0' }]);
});

test('the SBOM 404 falls back to the files at HEAD', async () => {
  const { fetch, calls } = fakeFetch([
    (url) => (url.endsWith('/dependency-graph/sbom') ? answer(404, { message: 'no graph' }) : null),
    (url) =>
      url === 'https://api.github.com/repos/fb0/repo/git/trees/HEAD?recursive=1'
        ? answer(200, { tree: [treeBlob('a b/package.json')], truncated: false })
        : null,
    (url) => (url === 'https://raw.githubusercontent.com/fb0/repo/HEAD/a%20b/package.json' ? answer(200, '{"dependencies":{"left-pad":"1.0.0"}}') : null),
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('fb0', 'repo')], { fetch, sleep: noWait });
  const result = out.repos[0];
  assert.equal(result.status, 'ok');
  assert.deepEqual(result.packages, [{ ecosystem: 'npm', name: 'left-pad', version: '1.0.0', files: ['a b/package.json'] }]);
  // the order of the asks: the SBOM, the tree at HEAD, the file at HEAD
  assert.deepEqual(urls(calls).slice(0, 3), [
    'https://api.github.com/repos/fb0/repo/dependency-graph/sbom',
    'https://api.github.com/repos/fb0/repo/git/trees/HEAD?recursive=1',
    'https://raw.githubusercontent.com/fb0/repo/HEAD/a%20b/package.json',
  ]);
});

test('the SBOM without a package falls back to the files at HEAD', async () => {
  const { fetch } = fakeFetch([
    sbomOf('fb1', []),
    (url) => (url.endsWith('/git/trees/HEAD?recursive=1') ? answer(200, { tree: [], truncated: false }) : null),
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('fb1', 'repo')], { fetch, sleep: noWait });
  assert.equal(out.repos[0].status, 'no-packages');
  assert.deepEqual(out.repos[0].packages, []);
});

test('the SBOM carries the mark of GitHub’s list, the files carry none', async () => {
  const sha = 'cccccccccccccccccccccccccccccccccccccccc';
  const { fetch } = fakeFetch([
    // no ref, the SBOM gives the packages: the mark stands
    sbomOf('sr0', ['pkg:npm/left-pad@1.0.0']),
    emptyTreeOf('sr0'),
    // a ref: the commits, the tree at the sha and the file
    (url) => (url === 'https://api.github.com/repos/sr1/repo/commits/v1' ? answer(200, sha) : null),
    (url) =>
      url === 'https://api.github.com/repos/sr1/repo/git/trees/' + sha + '?recursive=1'
        ? answer(200, { tree: [treeBlob('package.json')], truncated: false })
        : null,
    (url) =>
      url === 'https://raw.githubusercontent.com/sr1/repo/' + sha + '/package.json'
        ? answer(200, '{"dependencies":{"left-pad":"1.0.0"}}')
        : null,
    // no ref, the SBOM holds no package: the files at HEAD, no mark
    sbomOf('sr2', []),
    (url) =>
      url === 'https://api.github.com/repos/sr2/repo/git/trees/HEAD?recursive=1'
        ? answer(200, { tree: [], truncated: false })
        : null,
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('sr0', 'repo'), repo('sr1', 'repo', 'v1'), repo('sr2', 'repo')], {
    fetch,
    sleep: noWait,
  });
  // the repo read from GitHub's own list carries the mark (task 114)
  assert.equal(out.repos[0].status, 'ok');
  assert.equal(out.repos[0].source, 'github');
  // the repo read from the files at a ref carries nothing new
  assert.equal(out.repos[1].status, 'ok');
  assert.equal('source' in out.repos[1], false);
  // the repo whose SBOM was empty and whose files gave nothing: no mark
  assert.equal(out.repos[2].status, 'no-packages');
  assert.equal('source' in out.repos[2], false);
});

test('a missing repo in the fallback is not-found', async () => {
  const { fetch } = fakeFetch([
    (url) => (url.endsWith('/dependency-graph/sbom') ? answer(404, {}) : null),
    (url) => (url.endsWith('/git/trees/HEAD?recursive=1') ? answer(404, {}) : null),
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('nf0', 'repo')], { fetch, sleep: noWait });
  assert.equal(out.repos[0].status, 'not-found');
  assert.deepEqual(out.repos[0].packages, []);
});

test('a repo with a ref asks the commits, the tree at the sha and the files', async () => {
  const sha = '0123456789abcdef0123456789abcdef01234567';
  const { fetch, calls } = fakeFetch([
    (url) => (url === 'https://api.github.com/repos/rf0/repo/commits/v1.2' ? answer(200, sha) : null),
    (url) => (url === 'https://api.github.com/repos/rf0/repo/git/trees/' + sha + '?recursive=1' ? answer(200, { tree: [treeBlob('package.json')], truncated: false }) : null),
    (url) => (url === 'https://raw.githubusercontent.com/rf0/repo/' + sha + '/package.json' ? answer(200, '{"dependencies":{"left-pad":"1.0.0"}}') : null),
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('rf0', 'repo', 'v1.2')], { fetch, sleep: noWait });
  const result = out.repos[0];
  assert.equal(result.status, 'ok');
  assert.equal(result.sha, sha);
  assert.deepEqual(result.packages, [{ ecosystem: 'npm', name: 'left-pad', version: '1.0.0', files: ['package.json'] }]);
  // the commits ask carries the sha header
  assert.equal(calls[0].init.headers.Accept, 'application/vnd.github.sha');
  // the tree and the files ask the sha, not the ref
  assert.ok(urls(calls).includes('https://api.github.com/repos/rf0/repo/git/trees/' + sha + '?recursive=1'));
  // the OSV questions: the package and the commit, each on its own
  const body = JSON.parse(calls[3].init.body);
  assert.deepEqual(body.queries, [
    { package: { name: 'left-pad', ecosystem: 'npm' }, version: '1.0.0' },
    { commit: sha },
  ]);
});

test('a ref with a slash and an owner with a slash are encoded as one part', async () => {
  const sha = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  const { fetch, calls } = fakeFetch([
    (url) => (url === 'https://api.github.com/repos/sl%2Fsh/repo/commits/feature%2Fx' ? answer(200, sha) : null),
    (url) => (url.endsWith('/git/trees/' + sha + '?recursive=1') ? answer(200, { tree: [], truncated: false }) : null),
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('sl/sh', 'repo', 'feature/x')], { fetch, sleep: noWait });
  assert.equal(out.repos[0].status, 'no-packages');
  assert.ok(urls(calls).includes('https://api.github.com/repos/sl%2Fsh/repo/commits/feature%2Fx'));
});

test('the commits statuses: 404 not-found, 422 no-ref, 409 no-packages', async () => {
  const { fetch } = fakeFetch([
    (url) => (url === 'https://api.github.com/repos/st0/repo/commits/v9' ? answer(404, {}) : null),
    (url) => (url === 'https://api.github.com/repos/st1/repo/commits/v9' ? answer(422, {}) : null),
    (url) => (url === 'https://api.github.com/repos/st2/repo/commits/v9' ? answer(409, {}) : null),
    osvEmpty(),
  ]);
  const repos = [repo('st0', 'repo', 'v9'), repo('st1', 'repo', 'v9'), repo('st2', 'repo', 'v9')];
  const out = await checkRepos(repos, { fetch, sleep: noWait });
  assert.deepEqual(out.repos.map((r) => r.status), ['not-found', 'no-ref', 'no-packages']);
  for (const result of out.repos) {
    assert.deepEqual(result.packages, []);
    assert.equal(result.noVersion, 0);
  }
});

test('a broken sha answer fails the repo', async () => {
  const { fetch } = fakeFetch([
    (url) => (url.endsWith('/commits/v9') ? answer(200, 'not a sha') : null),
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('bs0', 'repo', 'v9')], { fetch, sleep: noWait });
  assert.equal(out.repos[0].status, 'failed');
  assert.ok(out.repos[0].notes.length > 0);
});

test('the tree without package files is no-packages', async () => {
  const sha = 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
  const { fetch } = fakeFetch([
    (url) => (url.endsWith('/commits/v9') ? answer(200, sha) : null),
    (url) => (url.endsWith('/git/trees/' + sha + '?recursive=1') ? answer(200, { tree: [{ path: 'README.md', type: 'blob', size: 10 }], truncated: false }) : null),
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('tp0', 'repo', 'v9')], { fetch, sleep: noWait });
  assert.equal(out.repos[0].status, 'no-packages');
});

test('a failed ask is tried once more and then failed', async () => {
  const { fetch, calls } = fakeFetch([
    (url) => (url.endsWith('/repos/fl0/repo/dependency-graph/sbom') ? answer(500, {}) : null),
    (url) => (url.endsWith('/repos/fl1/repo/dependency-graph/sbom') ? answer(403, {}) : null),
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('fl0', 'repo'), repo('fl1', 'repo')], { fetch, sleep: noWait });
  // one more try after a second, then failed: two asks each
  assert.equal(calls.filter((call) => call.url.endsWith('/repos/fl0/repo/dependency-graph/sbom')).length, 2);
  assert.equal(calls.filter((call) => call.url.endsWith('/repos/fl1/repo/dependency-graph/sbom')).length, 2);
  assert.equal(out.repos[0].status, 'failed');
  assert.equal(out.repos[1].status, 'failed');
  // a failed repo never looks like a repo without CVEs: it says why
  assert.ok(out.repos[0].notes.length > 0);
});

test('the limit in the middle of ten repos stops the asks that were not yet made', async () => {
  const reset = new Date(1700000000 * 1000).toISOString();
  let releaseGate = null;
  const gate = new Promise((resolve) => {
    releaseGate = resolve;
  });
  // the gate opens after enough turns for the module to have seen the limit
  const openGate = () => {
    let hop = Promise.resolve();
    for (let i = 0; i < 20; i++) hop = hop.then(() => {});
    hop.then(() => releaseGate());
  };
  const { fetch, calls } = fakeFetch([
    // the fifth repo meets the limit
    (url) =>
      url.includes('/lm5/')
        ? (openGate(), answer(403, { message: 'limited' }, { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': '1700000000' }))
        : null,
    // the repos asked before the limit were already asked: their answers wait on the gate
    async (url) => {
      if (!url.includes('/lm6/') && !url.includes('/lm7/') && !url.includes('/lm8/') && !url.includes('/lm9/')) return null;
      await gate;
      return answer(200, sbomBody(['pkg:npm/left-pad@1.0.0']));
    },
    sbomOf('lm0', ['pkg:npm/left-pad@1.0.0']),
    sbomOf('lm1', ['pkg:npm/left-pad@1.0.0']),
    sbomOf('lm2', ['pkg:npm/left-pad@1.0.0']),
    sbomOf('lm3', ['pkg:npm/left-pad@1.0.0']),
    sbomOf('lm4', ['pkg:npm/left-pad@1.0.0']),
    osvEmpty(),
  ]);
  const repos = [];
  for (let i = 0; i < 10; i++) repos.push(repo('lm' + i, 'repo'));
  const out = await checkRepos(repos, { fetch, sleep: noWait });
  // the repo that met the limit (the fifth) and the last repo, never asked:
  // both are limit, and the last one was never asked GitHub
  assert.equal(out.repos[5].status, 'limit');
  assert.equal(out.repos[5].limitUntil, reset);
  assert.equal(out.repos[9].status, 'limit');
  assert.equal(out.repos[9].limitUntil, reset);
  assert.equal(urls(calls).filter((url) => url.includes('/lm9/')).length, 0);
  // the repos asked before the limit keep their packages; their file names
  // could not be asked any more, and they say so
  for (const index of [0, 1, 2, 3, 4]) {
    assert.equal(out.repos[index].status, 'partial', 'repo ' + index);
    assert.deepEqual(out.repos[index].notes, ["Other package lists may exist: GitHub's file list was not read."]);
    assert.deepEqual(
      out.repos[index].packages,
      [{ ecosystem: 'npm', name: 'left-pad', version: '1.0.0', files: [] }],
      'repo ' + index
    );
  }
  // every repo that stands limit was either the one that met the limit or was
  // never asked: GitHub was not asked again in this run
  for (let i = 6; i < 10; i++) {
    if (out.repos[i].status === 'limit') {
      assert.equal(urls(calls).filter((url) => url.includes('/lm' + i + '/')).length, 0, 'repo ' + i);
    }
  }
});

test('fifty-one repos: the first fifty are asked and the last is too-many', async () => {
  const { fetch, calls } = fakeFetch([
    (url) => (url.includes('/mt') && url.endsWith('/dependency-graph/sbom') ? answer(200, sbomBody(['pkg:npm/shared/lib@1.0.0'])) : null),
    (url) => (url.includes('/mt') && url.endsWith('/git/trees/HEAD?recursive=1') ? answer(200, { tree: [], truncated: false }) : null),
    osvEmpty(),
  ]);
  const repos = [];
  for (let i = 0; i < 51; i++) repos.push(repo('mt' + i, 'repo'));
  const out = await checkRepos(repos, { fetch, sleep: noWait });
  assert.equal(out.repos.length, 51);
  assert.equal(out.repos[50].status, 'too-many');
  assert.equal(urls(calls).filter((url) => url.includes('/mt50/')).length, 0);
  assert.equal(urls(calls).filter((url) => url.endsWith('/dependency-graph/sbom')).length, 50);
  for (let i = 0; i < 50; i++) assert.equal(out.repos[i].status, 'ok', 'repo ' + i);
  // the shared package was asked once for all fifty repos
  const batches = calls.filter((call) => call.url === OSV_QUERY);
  assert.equal(batches.length, 1);
  const body = JSON.parse(batches[0].init.body);
  assert.deepEqual(body.queries, [{ package: { name: 'shared/lib', ecosystem: 'npm' }, version: '1.0.0' }]);
  for (let i = 0; i < 50; i++) {
    assert.equal(out.repos[i].findings.length, 0);
  }
});

test('a package shared by two repos is asked once', async () => {
  const { fetch, calls } = fakeFetch([
    sbomOf('sh0', ['pkg:npm/shared/lib@1.0.0']),
    sbomOf('sh1', ['pkg:npm/shared/lib@1.0.0']),
    osvVulns(['GHSA-sh0-shared']),
    osvDetails({ 'GHSA-sh0-shared': { aliases: ['CVE-2024-5555'], summary: 'one flaw' } }),
  ]);
  const out = await checkRepos([repo('sh0', 'repo'), repo('sh1', 'repo')], { fetch, sleep: noWait });
  const batches = calls.filter((call) => call.url === OSV_QUERY);
  assert.equal(batches.length, 1);
  const body = JSON.parse(batches[0].init.body);
  assert.equal(body.queries.length, 1);
  for (const result of out.repos) {
    assert.equal(result.findings.length, 1);
    assert.equal(result.findings[0].advisory, 'GHSA-sh0-shared');
    assert.equal(result.findings[0].own, false);
  }
  assert.equal(out.advisories.get('GHSA-sh0-shared').cves.join(','), 'CVE-2024-5555');
});

test('the commit is a question of its own and its findings are own', async () => {
  const sha = 'dddddddddddddddddddddddddddddddddddddddd';
  let seenQueries = null;
  const { fetch } = fakeFetch([
    (url) => (url.endsWith('/commits/v9') ? answer(200, sha) : null),
    (url) => (url.endsWith('/git/trees/' + sha + '?recursive=1') ? answer(200, { tree: [], truncated: false }) : null),
    (url, init) => {
      if (url !== OSV_QUERY) return null;
      seenQueries = JSON.parse(init.body).queries;
      return answer(200, { results: [{ vulns: [{ id: 'GHSA-cm0-own' }] }] });
    },
    (url) => (url.startsWith(OSV_VULNS) ? answer(200, { aliases: ['CVE-2024-8888'], summary: 'the project itself' }) : null),
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('cm0', 'repo', 'v9')], { fetch, sleep: noWait });
  // the commit stands alone in the query, without package and version
  assert.deepEqual(seenQueries, [{ commit: sha }]);
  const result = out.repos[0];
  // the status stays no-packages, the findings stand beside it
  assert.equal(result.status, 'no-packages');
  assert.deepEqual(result.findings, [
    { ecosystem: null, name: 'cm0/repo', version: 'v9', files: [], own: true, advisory: 'GHSA-cm0-own' },
  ]);
  assert.equal(out.advisories.get('GHSA-cm0-own').cves.join(','), 'CVE-2024-8888');
});

test('the limit of GitHub counts for the tree as well', async () => {
  const sha = 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee';
  const { fetch } = fakeFetch([
    (url) => (url.endsWith('/commits/v9') ? answer(200, sha) : null),
    (url) =>
      url.includes('/git/trees/')
        ? answer(403, { message: 'limited' }, { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': '1700000000' })
        : null,
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('tl0', 'repo', 'v9')], { fetch, sleep: noWait });
  const result = out.repos[0];
  assert.equal(result.status, 'limit');
  assert.equal(result.limitUntil, new Date(1700000000 * 1000).toISOString());
});

test('the limit of GitHub counts in the fallback as well', async () => {
  const { fetch } = fakeFetch([
    (url) => (url.endsWith('/dependency-graph/sbom') ? answer(404, {}) : null),
    (url) =>
      url.includes('/git/trees/HEAD')
        ? answer(429, { message: 'limited' }, { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': '1700000060' })
        : null,
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('tl1', 'repo')], { fetch, sleep: noWait });
  assert.equal(out.repos[0].status, 'limit');
  assert.equal(out.repos[0].limitUntil, new Date(1700000060 * 1000).toISOString());
});

test('the limit for the Go check leaves the packages, and says the note and the limit', async () => {
  const { fetch } = fakeFetch([
    sbomOf('tl2', ['pkg:golang/github.com/azure/go-jwks@v1.0.0']),
    (url) =>
      url.includes('/git/trees/HEAD')
        ? answer(403, { message: 'limited' }, { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': '1700000060' })
        : null,
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('tl2', 'repo')], { fetch, sleep: noWait });
  const result = out.repos[0];
  assert.equal(result.status, 'partial');
  assert.deepEqual(result.notes, ['Go packages could not be checked for sure']);
  assert.equal(result.limitUntil, new Date(1700000060 * 1000).toISOString());
  // the packages already known stay, as GitHub wrote them
  assert.deepEqual(result.packages, [{ ecosystem: 'Go', name: 'github.com/azure/go-jwks', version: '1.0.0', files: [] }]);
});

test('an empty repo answers 409 to the tree as well', async () => {
  const sha = 'ffffffffffffffffffffffffffffffffffffffff';
  const { fetch } = fakeFetch([
    (url) => (url.endsWith('/commits/v9') ? answer(200, sha) : null),
    (url) => (url.includes('/git/trees/' + sha) ? answer(409, {}) : null),
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('em0', 'repo', 'v9')], { fetch, sleep: noWait });
  const result = out.repos[0];
  assert.equal(result.status, 'no-packages');
  // the commit question of the sha stands, and the status stays
  assert.equal(result.findings.length, 0);
});

// ---------------------------------------------------------------------------
// the OSV step
// ---------------------------------------------------------------------------

test('the OSV questions are paged', async () => {
  const { fetch, calls } = fakeFetch([
    sbomOf('pg0', ['pkg:npm/page/lib@1.0.0']),
    emptyTreeOf('pg0'),
    (url, init) => {
      if (url !== OSV_QUERY) return null;
      const body = JSON.parse(init.body);
      if (!body.queries[0].page_token) {
        return answer(200, { results: [{ vulns: [{ id: 'GHSA-pg0-a' }], next_page_token: 'tok-2' }] });
      }
      return answer(200, { results: [{ vulns: [{ id: 'GHSA-pg0-b' }] }] });
    },
    osvDetails({
      'GHSA-pg0-a': { aliases: ['CVE-2020-1111'], summary: 'first' },
      'GHSA-pg0-b': { aliases: [], summary: 'second' },
    }),
  ]);
  const out = await checkRepos([repo('pg0', 'repo')], { fetch, sleep: noWait });
  const batches = calls.filter((call) => call.url === OSV_QUERY);
  assert.equal(batches.length, 2);
  const second = JSON.parse(batches[1].init.body);
  assert.equal(second.queries[0].page_token, 'tok-2');
  const result = out.repos[0];
  assert.equal(result.status, 'ok');
  assert.deepEqual(result.findings.map((f) => f.advisory).sort(), ['GHSA-pg0-a', 'GHSA-pg0-b']);
  assert.equal(out.advisories.size, 2);
  assert.deepEqual(out.advisories.get('GHSA-pg0-a').cves, ['CVE-2020-1111']);
});

test('a failed OSV question leaves the repo partial, not clean', async () => {
  const { fetch, calls } = fakeFetch([
    sbomOf('fq0', ['pkg:npm/fail/lib@1.0.0']),
    (url) => (url === OSV_QUERY ? answer(500, {}) : null),
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('fq0', 'repo')], { fetch, sleep: noWait });
  const result = out.repos[0];
  assert.equal(result.status, 'partial');
  assert.ok(result.notes.some((note) => note === '1 package could not be checked'), 'the note names the count');
  assert.deepEqual(result.findings, []);
  // the question was tried three times: once and twice more
  assert.equal(calls.filter((call) => call.url === OSV_QUERY).length, 3);
});

test('a failed advisory detail leaves the repo partial, not clean', async () => {
  const { fetch, calls } = fakeFetch([
    sbomOf('fq1', ['pkg:npm/detail/lib@1.0.0']),
    osvVulns(['GHSA-fq1-bad']),
    (url) => (url.startsWith(OSV_VULNS) ? answer(404, {}) : null),
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('fq1', 'repo')], { fetch, sleep: noWait });
  const result = out.repos[0];
  assert.equal(result.status, 'partial');
  assert.ok(result.notes.some((note) => note === '1 package could not be checked'), 'the note names the count');
  assert.deepEqual(result.findings, []);
  assert.equal(calls.filter((call) => call.url.startsWith(OSV_VULNS)).length, 3);
});

test('a question OSV does not like splits the batch and does not spoil the rest', async () => {
  // three questions, the middle one is the odd one and gets 400 on its own
  const { fetch, calls } = fakeFetch([
    sbomOf('sp0', ['pkg:npm/good/a@1.0.0', 'pkg:npm/odd/b@1.0.0', 'pkg:npm/good/c@1.0.0']),
    emptyTreeOf('sp0'),
    (url, init) => {
      if (url !== OSV_QUERY) return null;
      const body = JSON.parse(init.body);
      const names = body.queries.map((query) => (query.package ? query.package.name : ''));
      if (names.indexOf('odd/b') !== -1) return answer(400, { error: 'oneof field is already set' });
      return answer(200, { results: body.queries.map(() => ({ vulns: [] })) });
    },
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('sp0', 'repo')], { fetch, sleep: noWait });
  const result = out.repos[0];
  // the two good questions were answered; only the odd one is not checked
  assert.equal(result.status, 'partial');
  assert.deepEqual(result.notes, ['1 package could not be checked']);
  // the batch was split down to single questions, and never repeated after a 400
  const posts = calls.filter((call) => call.url === OSV_QUERY);
  assert.deepEqual(posts.map((post) => JSON.parse(post.init.body).queries.length), [3, 2, 1, 1, 1]);
});

test('an answer with another count of results is a failed answer', async () => {
  const { fetch, calls } = fakeFetch([
    sbomOf('ln0', ['pkg:npm/good/a@1.0.0', 'pkg:npm/good/c@1.0.0']),
    emptyTreeOf('ln0'),
    (url) => {
      if (url !== OSV_QUERY) return null;
      // two questions, one row: the answer cannot be trusted
      return answer(200, { results: [{ vulns: [] }] });
    },
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('ln0', 'repo')], { fetch, sleep: noWait });
  const result = out.repos[0];
  assert.equal(result.status, 'partial');
  assert.deepEqual(result.notes, ['2 packages could not be checked']);
  // the wrong count is a protocol mistake: it is not asked again
  assert.equal(calls.filter((call) => call.url === OSV_QUERY).length, 1);
});

test('a question that pages over 20 pages stops and is not checked', async () => {
  const { fetch, calls } = fakeFetch([
    sbomOf('pp0', ['pkg:npm/page/lib@1.0.0']),
    emptyTreeOf('pp0'),
    (url) => {
      if (url !== OSV_QUERY) return null;
      // every page hands on to the next: the question never ends
      return answer(200, { results: [{ vulns: [], next_page_token: 'again' }] });
    },
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('pp0', 'repo')], { fetch, sleep: noWait });
  const result = out.repos[0];
  assert.equal(result.status, 'partial');
  assert.deepEqual(result.notes, ['1 package could not be checked']);
  assert.equal(calls.filter((call) => call.url === OSV_QUERY).length, 20);
});

test('an error from somewhere unexpected leaves nothing clean', async () => {
  const { fetch } = fakeFetch([
    sbomOf('ue0', ['pkg:npm/good/a@1.0.0']),
    emptyTreeOf('ue0'),
    (url) => {
      if (url !== OSV_QUERY) return null;
      throw new Error('a bug of the run'); // no abort: the run still resolves
    },
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('ue0', 'repo')], { fetch, sleep: noWait });
  const result = out.repos[0];
  assert.equal(result.status, 'partial');
  assert.deepEqual(result.notes, ['1 package could not be checked']);
  assert.deepEqual(result.findings, []);
});

test('the failed commit question says the project could not be checked', async () => {
  const sha = '1111111111111111111111111111111111111111';
  const { fetch, calls } = fakeFetch([
    (url) => (url.endsWith('/commits/v9') ? answer(200, sha) : null),
    (url) => (url.endsWith('/git/trees/' + sha + '?recursive=1') ? answer(200, { tree: [], truncated: false }) : null),
    (url, init) => {
      if (url !== OSV_QUERY) return null;
      const body = JSON.parse(init.body);
      if (body.queries[0] && body.queries[0].commit) return answer(500, {}); // the commit question fails
      return answer(200, { results: body.queries.map(() => ({ vulns: [] })) });
    },
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('cf0', 'repo', 'v9')], { fetch, sleep: noWait });
  const result = out.repos[0];
  assert.equal(result.status, 'partial');
  assert.deepEqual(result.notes, ['The project itself could not be checked']);
  // the commit question was tried three times
  const posts = calls.filter((call) => call.url === OSV_QUERY);
  assert.equal(posts.filter((post) => JSON.parse(post.init.body).queries[0].commit === sha).length, 3);
});

test('an odd id is refused and never goes into an address', async () => {
  const long = 'A' + 'b'.repeat(82); // 83 characters: too long
  const { fetch, calls } = fakeFetch([
    sbomOf('id0', ['pkg:npm/odd/lib@1.0.0']),
    emptyTreeOf('id0'),
    osvVulns(['../../etc/passwd', 'x', long, 'GHSA-id0-ok']),
    (url) => (url.startsWith(OSV_VULNS) ? answer(200, { aliases: [], summary: 'ok' }) : null),
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('id0', 'repo')], { fetch, sleep: noWait });
  const detailUrls = urls(calls).filter((url) => url.startsWith(OSV_VULNS));
  assert.deepEqual(detailUrls, [OSV_VULNS + 'GHSA-id0-ok']);
  const result = out.repos[0];
  assert.equal(result.status, 'ok');
  assert.deepEqual(result.findings.map((f) => f.advisory), ['GHSA-id0-ok']);
  assert.equal(out.advisories.size, 1);
});

test('a withdrawn advisory is left out and a MAL- id is kept as malware', async () => {
  const { fetch } = fakeFetch([
    sbomOf('wd0', ['pkg:npm/wd/lib@1.0.0']),
    emptyTreeOf('wd0'),
    osvVulns(['GHSA-wd0-out', 'MAL-2024-9999', 'GHSA-wd0-in']),
    osvDetails({
      'GHSA-wd0-out': { withdrawn: '2024-05-01T00:00:00Z', aliases: [] },
      'MAL-2024-9999': { aliases: ['CVE-2024-9999'], summary: 'a harmful package' },
      'GHSA-wd0-in': { aliases: ['CVE-2024-1234'], summary: 'a flaw' },
    }),
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('wd0', 'repo')], { fetch, sleep: noWait });
  assert.equal(out.advisories.has('GHSA-wd0-out'), false);
  assert.equal(out.advisories.get('MAL-2024-9999').malware, true);
  assert.deepEqual(out.advisories.get('GHSA-wd0-in').cves, ['CVE-2024-1234']);
  const findings = out.repos[0].findings.map((f) => f.advisory).sort();
  assert.deepEqual(findings, ['GHSA-wd0-in', 'MAL-2024-9999']);
  assert.equal(out.repos[0].status, 'ok');
});

test('the session keeps an ok repo state and the advisories', async () => {
  const rules = [
    sbomOf('sc0', ['pkg:npm/cache/lib@1.0.0']),
    emptyTreeOf('sc0'),
    osvVulns(['GHSA-sc0-a']),
    osvDetails({ 'GHSA-sc0-a': { aliases: ['CVE-2024-7777'], summary: 'kept' } }),
    osvEmpty(),
  ];
  const first = fakeFetch(rules);
  const out1 = await checkRepos([repo('sc0', 'repo')], { fetch: first.fetch, sleep: noWait });
  assert.equal(out1.repos[0].status, 'ok');
  assert.equal(out1.repos[0].findings.length, 1);

  // the second run of the same repo: no GitHub ask, no detail ask
  const second = fakeFetch(rules);
  const out2 = await checkRepos([repo('sc0', 'repo')], { fetch: second.fetch, sleep: noWait });
  assert.equal(urls(second.calls).filter((url) => url.startsWith('https://api.github.com/')).length, 0);
  assert.equal(urls(second.calls).filter((url) => url.startsWith(OSV_VULNS)).length, 0);
  assert.equal(out2.repos[0].status, 'ok');
  assert.equal(out2.repos[0].findings.length, 1);
  assert.equal(out2.advisories.get('GHSA-sc0-a').summary, 'kept');
  assert.deepEqual(out2.repos[0].packages, out1.repos[0].packages);
});

// ---------------------------------------------------------------------------
// the Go packages
// ---------------------------------------------------------------------------

test('the Go packages are checked against the go.mod files', async () => {
  const { fetch, calls } = fakeFetch([
    sbomOf('go0', ['pkg:golang/github.com/azure/go-jwks@v1.0.0', 'pkg:golang/github.com/only/sbom@v2.0.0', 'pkg:npm/left-pad@1.0.0']),
    (url) => (url === 'https://api.github.com/repos/go0/repo/git/trees/HEAD?recursive=1' ? answer(200, { tree: [treeBlob('go.mod')], truncated: false }) : null),
    (url) => (url === 'https://raw.githubusercontent.com/go0/repo/HEAD/go.mod' ? answer(200, 'module example\n\nrequire github.com/Azure/go-jwks v1.0.0\n') : null),
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('go0', 'repo')], { fetch, sleep: noWait });
  const result = out.repos[0];
  assert.equal(result.status, 'ok');
  assert.deepEqual(result.notes, []);
  // the go.mod package wins with its case and its file, in the place of the
  // SBOM entry it answers to; the SBOM-only one stays as it is
  assert.deepEqual(result.packages, [
    { ecosystem: 'Go', name: 'github.com/Azure/go-jwks', version: '1.0.0', files: ['go.mod'] },
    { ecosystem: 'Go', name: 'github.com/only/sbom', version: '2.0.0', files: [] },
    { ecosystem: 'npm', name: 'left-pad', version: '1.0.0', files: [] },
  ]);
  assert.ok(urls(calls).includes('https://raw.githubusercontent.com/go0/repo/HEAD/go.mod'));
});

test('Go packages that cannot be checked make the repo partial', async () => {
  const { fetch } = fakeFetch([
    sbomOf('go1', ['pkg:golang/github.com/azure/go-jwks@v1.0.0']),
    (url) => (url.endsWith('/git/trees/HEAD?recursive=1') ? answer(200, { tree: [treeBlob('go.mod')], truncated: false }) : null),
    (url) => (url === 'https://raw.githubusercontent.com/go1/repo/HEAD/go.mod' ? answer(500, {}) : null),
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('go1', 'repo')], { fetch, sleep: noWait });
  const result = out.repos[0];
  assert.equal(result.status, 'partial');
  assert.deepEqual(result.notes, ['Go packages could not be checked for sure']);
  // the packages stay as GitHub wrote them
  assert.deepEqual(result.packages, [{ ecosystem: 'Go', name: 'github.com/azure/go-jwks', version: '1.0.0', files: [] }]);
});

test('the Go check reads only the go.mod files it may', async () => {
  const { fetch, calls } = fakeFetch([
    sbomOf('gr0', ['pkg:golang/github.com/azure/go-jwks@v1.0.0']),
    (url) =>
      url.endsWith('/git/trees/HEAD?recursive=1')
        ? answer(200, {
            tree: [
              { path: 'vendor/go.mod', type: 'blob', size: 10 },
              { path: 'testdata/x/go.mod', type: 'blob', size: 10 },
              { path: 'go.mod', type: 'blob', size: 10 },
              { path: 'sub/go.mod', type: 'blob', size: 10 },
            ],
            truncated: false,
          })
        : null,
    (url) => (url === 'https://raw.githubusercontent.com/gr0/repo/HEAD/go.mod' ? answer(200, 'module example\n\nrequire github.com/Azure/go-jwks v1.0.0\n') : null),
    (url) => (url === 'https://raw.githubusercontent.com/gr0/repo/HEAD/sub/go.mod' ? answer(200, 'module sub\n\nrequire github.com/other/thing v2.0.0\n') : null),
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('gr0', 'repo')], { fetch, sleep: noWait });
  const result = out.repos[0];
  assert.equal(result.status, 'ok');
  // nothing in vendor/ or testdata/ is read
  const rawUrls = urls(calls).filter((url) => url.includes('/raw.githubusercontent.com/'));
  assert.deepEqual(rawUrls, [
    'https://raw.githubusercontent.com/gr0/repo/HEAD/go.mod',
    'https://raw.githubusercontent.com/gr0/repo/HEAD/sub/go.mod',
  ]);
  assert.deepEqual(result.packages, [
    { ecosystem: 'Go', name: 'github.com/Azure/go-jwks', version: '1.0.0', files: ['go.mod'] },
    { ecosystem: 'Go', name: 'github.com/other/thing', version: '2.0.0', files: ['sub/go.mod'] },
  ]);
});

test('a cut of the go.mod files gives the Go note', async () => {
  const tree = [];
  for (let i = 0; i < 61; i++) tree.push(treeBlob('g' + String(i).padStart(2, '0') + '/go.mod'));
  const { fetch } = fakeFetch([
    sbomOf('gr1', ['pkg:golang/github.com/azure/go-jwks@v1.0.0']),
    (url) => (url.endsWith('/git/trees/HEAD?recursive=1') ? answer(200, { tree, truncated: false }) : null),
    (url) => (url.includes('/raw.githubusercontent.com/') ? answer(200, 'module x\n\nrequire github.com/Azure/go-jwks v1.0.0\n') : null),
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('gr1', 'repo')], { fetch, sleep: noWait });
  const result = out.repos[0];
  assert.equal(result.status, 'partial');
  assert.deepEqual(result.notes, ['Go packages could not be checked for sure']);
  // the check was not for sure: the packages stay as GitHub wrote them
  assert.deepEqual(result.packages, [{ ecosystem: 'Go', name: 'github.com/azure/go-jwks', version: '1.0.0', files: [] }]);
});

// ---------------------------------------------------------------------------
// the cuts of the file step
// ---------------------------------------------------------------------------

test('the file cuts say what they cut', async () => {
  const { fetch } = fakeFetch([
    (url) => (url.endsWith('/dependency-graph/sbom') ? answer(404, {}) : null),
    (url) =>
      url.endsWith('/git/trees/HEAD?recursive=1')
        ? answer(200, {
            tree: [
              treeBlob('package.json', 6 * 1024 * 1024),
              treeBlob('a/requirements.txt'),
              treeBlob('b/pom.xml'),
              treeBlob('c/package.json'),
            ],
            truncated: true,
          })
        : null,
    (url) => (url === 'https://raw.githubusercontent.com/pt0/repo/HEAD/a/requirements.txt' ? answer(404, {}) : null),
    (url) => (url === 'https://raw.githubusercontent.com/pt0/repo/HEAD/b/pom.xml' ? answer(200, 'this is no pom') : null),
    (url) => (url === 'https://raw.githubusercontent.com/pt0/repo/HEAD/c/package.json' ? answer(200, '{"dependencies":{"left-pad":"1.0.0"}}') : null),
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('pt0', 'repo')], { fetch, sleep: noWait });
  const result = out.repos[0];
  assert.equal(result.status, 'partial');
  assert.ok(result.notes.some((note) => note.includes('cut the file list short')), 'the truncated tree is named');
  assert.ok(result.notes.some((note) => note.includes('package.json is over 5 MB')), 'the too large file is named');
  assert.ok(result.notes.some((note) => note.includes('a/requirements.txt was not found')), 'the missing file is named');
  assert.ok(result.notes.some((note) => note.includes('b/pom.xml could not be read')), 'the unreadable file is named');
  assert.deepEqual(result.packages, [{ ecosystem: 'npm', name: 'left-pad', version: '1.0.0', files: ['c/package.json'] }]);
});

test('more than sixty files read the shallowest sixty', async () => {
  const tree = [treeBlob('deep/deep/deep/package.json')];
  for (let i = 1; i <= 60; i++) tree.push(treeBlob('f' + String(i).padStart(2, '0') + '/package.json'));
  const { fetch, calls } = fakeFetch([
    (url) => (url.endsWith('/dependency-graph/sbom') ? answer(404, {}) : null),
    (url) => (url.endsWith('/git/trees/HEAD?recursive=1') ? answer(200, { tree, truncated: false }) : null),
    (url) => (url.includes('/raw.githubusercontent.com/') ? answer(200, '{"dependencies":{"left-pad":"1.0.0"}}') : null),
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('mx0', 'repo')], { fetch, sleep: noWait });
  const result = out.repos[0];
  assert.equal(result.status, 'partial');
  assert.ok(result.notes.some((note) => note.includes('61') && note.includes('60')), 'the count is named');
  // the deep file was not read, the shallow ones were, the shallowest first
  assert.equal(urls(calls).filter((url) => url.includes('/deep/')).length, 0);
  const rawUrls = urls(calls).filter((url) => url.includes('/raw.githubusercontent.com/'));
  assert.equal(rawUrls.length, 60);
  assert.equal(rawUrls[0], 'https://raw.githubusercontent.com/mx0/repo/HEAD/f01/package.json');
});

test('the files of one repo are read six at a time, in the order of the tree', async () => {
  let active = 0;
  let peak = 0;
  const tree = [];
  for (let i = 0; i < 12; i++) tree.push(treeBlob('f' + String(i).padStart(2, '0') + '/package.json'));
  const { fetch } = fakeFetch([
    (url) => (url.endsWith('/dependency-graph/sbom') ? answer(404, {}) : null),
    (url) => (url.endsWith('/git/trees/HEAD?recursive=1') ? answer(200, { tree, truncated: false }) : null),
    async (url) => {
      if (!url.includes('/raw.githubusercontent.com/')) return null;
      active++;
      if (active > peak) peak = active;
      await new Promise((resolve) => setImmediate(resolve));
      active--;
      const dir = url.split('/HEAD/')[1].split('/')[0]; // f00, f01, ...
      return answer(200, '{"dependencies":{"lib' + dir + '":"1.0.0"}}');
    },
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('fx0', 'repo')], { fetch, sleep: noWait });
  const result = out.repos[0];
  assert.equal(result.status, 'ok');
  // six at a time, and never more
  assert.equal(peak, 6);
  // the order of the result is the order of the tree
  assert.deepEqual(
    result.packages.map((pkg) => pkg.name),
    ['libf00', 'libf01', 'libf02', 'libf03', 'libf04', 'libf05', 'libf06', 'libf07', 'libf08', 'libf09', 'libf10', 'libf11']
  );
});

test('a package named constructor is a package like any other', async () => {
  const { fetch } = fakeFetch([
    (url) => (url.endsWith('/dependency-graph/sbom') ? answer(404, {}) : null),
    (url) => (url.endsWith('/git/trees/HEAD?recursive=1') ? answer(200, { tree: [treeBlob('package.json')], truncated: false }) : null),
    (url) => (url.endsWith('/HEAD/package.json') ? answer(200, '{"dependencies":{"constructor":"1.0.0"}}') : null),
    osvVulns(['GHSA-cn0-a']),
    osvDetails({ 'GHSA-cn0-a': { aliases: ['CVE-2024-3333'], summary: 'odd name' } }),
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('cn0', 'repo')], { fetch, sleep: noWait });
  const result = out.repos[0];
  assert.deepEqual(result.packages, [{ ecosystem: 'npm', name: 'constructor', version: '1.0.0', files: ['package.json'] }]);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].name, 'constructor');
});

// ---------------------------------------------------------------------------
// the shape of the asks
// ---------------------------------------------------------------------------

test('the asks carry the fixed options', async () => {
  const sha = 'cccccccccccccccccccccccccccccccccccccccc';
  const controller = new AbortController();
  const { fetch, calls } = fakeFetch([
    (url) => (url.endsWith('/commits/v9') ? answer(200, sha) : null),
    (url) => (url.endsWith('/git/trees/' + sha + '?recursive=1') ? answer(200, { tree: [treeBlob('package.json')], truncated: false }) : null),
    (url) => (url.includes('/raw.githubusercontent.com/') ? answer(200, '{"dependencies":{"left-pad":"1.0.0"}}') : null),
    (url) => (url === OSV_QUERY ? answer(200, { results: [{ vulns: [{ id: 'GHSA-op0-a' }] }] }) : null),
    (url) => (url.startsWith(OSV_VULNS) ? answer(200, { aliases: [], summary: 'x' }) : null),
    osvEmpty(),
  ]);
  await checkRepos([repo('op0', 'repo', 'v9')], { fetch, sleep: noWait, signal: controller.signal });
  for (const call of calls) {
    assert.equal(call.init.credentials, 'omit', call.url);
    assert.equal(call.init.referrerPolicy, 'no-referrer', call.url);
    assert.equal(call.init.cache, 'default', call.url);
    assert.equal(call.init.signal, controller.signal, call.url);
  }
  const github = calls.filter((call) => call.url.startsWith('https://api.github.com/'));
  for (const call of github) assert.equal(call.method, 'GET', call.url);
  const commits = github.find((call) => call.url.includes('/commits/'));
  assert.equal(commits.init.headers.Accept, 'application/vnd.github.sha');
  const post = calls.find((call) => call.url === OSV_QUERY);
  assert.equal(post.method, 'POST');
  assert.equal(post.init.headers['Content-Type'], 'application/json');
  const body = JSON.parse(post.init.body);
  assert.ok(Array.isArray(body.queries));
});

test('the progress says the three steps', async () => {
  const { fetch } = fakeFetch([
    sbomOf('pr0', ['pkg:npm/prog/lib@1.0.0']),
    emptyTreeOf('pr0'),
    osvVulns(['GHSA-pr0-a']),
    osvDetails({ 'GHSA-pr0-a': { aliases: [], summary: 'x' } }),
    osvEmpty(),
  ]);
  const events = [];
  await checkRepos([repo('pr0', 'repo')], { fetch, sleep: noWait, onProgress: (event) => events.push(event) });
  // the repo has no ref, so it has no question of its own commit; the second
  // GitHub step is the tree of the file names of task 108
  assert.deepEqual(events, [
    { step: 'github', done: 1, total: 1 },
    { step: 'github', done: 1, total: 1 },
    { step: 'osv', done: 1, total: 1 },
    { step: 'details', done: 1, total: 1 },
  ]);
});

// ---------------------------------------------------------------------------
// the stop
// ---------------------------------------------------------------------------

test('an abort before the run stops it at once', async () => {
  const controller = new AbortController();
  controller.abort();
  const { fetch, calls } = fakeFetch([osvEmpty()]);
  await assert.rejects(checkRepos([repo('ab0', 'repo')], { fetch, sleep: noWait, signal: controller.signal }), (err) => {
    assert.equal(err.name, 'AbortError');
    return true;
  });
  assert.equal(calls.length, 0);
});

test('an abort stops a waiting retry', async () => {
  const controller = new AbortController();
  const sleep = () => {
    controller.abort();
    return Promise.reject(abortErr());
  };
  const { fetch, calls } = fakeFetch([
    (url) => (url.endsWith('/dependency-graph/sbom') ? answer(500, {}) : null),
    osvEmpty(),
  ]);
  await assert.rejects(checkRepos([repo('ab1', 'repo')], { fetch, sleep, signal: controller.signal }), (err) => {
    assert.equal(err.name, 'AbortError');
    return true;
  });
  // the first ask, then the wait, then the stop: no second ask
  assert.equal(calls.length, 1);
});

test('an abort stops everything at once', async () => {
  const controller = new AbortController();
  const onProgress = (event) => {
    if (event.step === 'github' && event.done === 1) controller.abort();
  };
  const { fetch, calls } = fakeFetch([
    sbomOf('ac0', ['pkg:npm/left-pad@1.0.0']),
    sbomOf('ac1', ['pkg:npm/left-pad@1.0.0']),
    sbomOf('ac2', ['pkg:npm/left-pad@1.0.0']),
    sbomOf('ac3', ['pkg:npm/left-pad@1.0.0']),
    osvEmpty(),
  ]);
  const repos = [repo('ac0', 'repo'), repo('ac1', 'repo'), repo('ac2', 'repo'), repo('ac3', 'repo')];
  await assert.rejects(checkRepos(repos, { fetch, sleep: noWait, signal: controller.signal, onProgress }), (err) => {
    assert.equal(err.name, 'AbortError');
    return true;
  });
  assert.equal(calls.filter((call) => call.url.endsWith('/dependency-graph/sbom')).length, 4);
});
test('a run that breaks while it reads the details leaves no repo clean', async () => {
  // ten are read at a time: with twelve, two stay unread
  const ids = Array.from({ length: 12 }, (_, i) => 'BROKEN-' + (1000 + i));
  const { fetch } = fakeFetch([
    sbomOf('broken0', ['pkg:npm/left-pad@1.0.0']),
    emptyTreeOf('broken0'),
    osvVulns(ids),
    osvDetails(Object.fromEntries(ids.map((id) => [id, { id }]))),
  ]);
  const onProgress = (at) => { if (at.step === 'details') throw new Error('the page broke'); };
  const out = await checkRepos([repo('broken0', 'repo')], { fetch, sleep: noWait, onProgress });
  assert.equal(out.repos[0].status, 'partial');
  assert.deepEqual(out.repos[0].notes, ['1 package could not be checked']);
});

// ---------------------------------------------------------------------------
// the file names of the package lists (task 108)
// ---------------------------------------------------------------------------

test('the file names come after the lists of all repos, and a limit in the middle leaves the packages', async () => {
  // ten repos, all read by their SBOM; the tree of repo 4 meets the limit, and
  // its answer waits until every other tree ask has been made, so the order of
  // the run is fixed
  let releaseGate = null;
  const gate = new Promise((resolve) => {
    releaseGate = resolve;
  });
  let dispatched = 0;
  const rules = [
    async (url) => {
      if (url === 'https://api.github.com/repos/nm4/repo/git/trees/HEAD?recursive=1') {
        await gate;
        return answer(403, { message: 'limited' }, { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': '1700000000' });
      }
      return null;
    },
    (url) => {
      const m = /^https:\/\/api\.github\.com\/repos\/(nm\d)\/repo\/git\/trees\/HEAD\?recursive=1$/.exec(url);
      if (!m) return null;
      dispatched++;
      if (dispatched === 9) releaseGate();
      // repo 0 holds a list the page cannot read; the others only a file that
      // GitHub has read
      const tree = m[1] === 'nm0' ? ['mix.lock'] : ['package-lock.json'];
      return answer(200, { tree: tree.map((path) => ({ path, type: 'blob', size: 10 })), truncated: false });
    },
  ];
  for (let i = 0; i < 10; i++) rules.push(sbomOf('nm' + i, ['pkg:npm/left-pad@1.0.0']));
  rules.push(osvEmpty());
  const { fetch, calls } = fakeFetch(rules);
  const repos = [];
  for (let i = 0; i < 10; i++) repos.push(repo('nm' + i, 'repo'));
  const out = await checkRepos(repos, { fetch, sleep: noWait });
  // every SBOM ask comes before every tree ask: the lists of all repos of the
  // run are read before the file names of any of them
  const order = urls(calls);
  const firstTree = order.findIndex((url) => url.includes('/git/trees/'));
  assert.ok(firstTree !== -1, 'a tree was asked');
  for (let i = 0; i < firstTree; i++) {
    assert.ok(order[i].endsWith('/dependency-graph/sbom'), 'ask ' + i + ' is no SBOM');
  }
  // the packages of every repo are there, whatever the limit did
  for (let i = 0; i < 10; i++) {
    assert.deepEqual(
      out.repos[i].packages,
      [{ ecosystem: 'npm', name: 'left-pad', version: '1.0.0', files: [] }],
      'repo ' + i
    );
  }
  // repo 0 names its unread list; the repos with a clean tree stay ok
  assert.equal(out.repos[0].status, 'partial');
  assert.deepEqual(out.repos[0].notes, ['Not read: mix.lock (Elixir).']);
  for (const i of [1, 2, 3, 5, 6, 7, 8, 9]) {
    assert.equal(out.repos[i].status, 'ok', 'repo ' + i);
    assert.deepEqual(out.repos[i].notes, [], 'repo ' + i);
  }
  // the repo that met the limit keeps its packages and says the file list was
  // not read; it is partial, and not asked again
  assert.equal(out.repos[4].status, 'partial');
  assert.deepEqual(out.repos[4].notes, ["Other package lists may exist: GitHub's file list was not read."]);
});

test('the tree of a Go repo is asked once, for the go.mod files and the file names', async () => {
  const { fetch, calls } = fakeFetch([
    sbomOf('goc', ['pkg:golang/github.com/azure/go-jwks@v1.0.0', 'pkg:npm/left-pad@1.0.0']),
    (url) =>
      url === 'https://api.github.com/repos/goc/repo/git/trees/HEAD?recursive=1'
        ? answer(200, { tree: [treeBlob('go.mod'), treeBlob('mix.lock')], truncated: false })
        : null,
    (url) => (url === 'https://raw.githubusercontent.com/goc/repo/HEAD/go.mod' ? answer(200, 'module example\n\nrequire github.com/Azure/go-jwks v1.0.0\n') : null),
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('goc', 'repo')], { fetch, sleep: noWait });
  const result = out.repos[0];
  // the one tree serves the go.mod files and the names of task 108: mix.lock
  // is unread, and GitHub was asked for the tree once only
  assert.equal(result.status, 'partial');
  assert.deepEqual(result.notes, ['Not read: mix.lock (Elixir).']);
  assert.equal(calls.filter((call) => call.url.includes('/git/trees/')).length, 1);
});

test('a file list that GitHub cut short never leaves the repo "ok", and says so once', async () => {
  const { fetch } = fakeFetch([
    sbomOf('ct0', ['pkg:npm/left-pad@1.0.0']),
    sbomOf('ct1', ['pkg:npm/left-pad@1.0.0', 'pkg:golang/example.com/x@1.0.0']),
    (url) =>
      url.includes('/git/trees/HEAD')
        ? answer(200, { tree: [{ path: 'package-lock.json', type: 'blob', size: 10 }], truncated: true })
        : null,
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('ct0', 'repo'), repo('ct1', 'repo')], { fetch, sleep: noWait });
  for (const got of out.repos) {
    assert.equal(got.status, 'partial');
    assert.equal(got.notes.filter((note) => note.startsWith('GitHub cut the file list short')).length, 1);
  }
});

test('a repo whose file list GitHub does not show says that lists may be missing', async () => {
  const { fetch } = fakeFetch([
    sbomOf('nf0', ['pkg:npm/left-pad@1.0.0']),
    (url) => (url.includes('/git/trees/HEAD') ? answer(404, { message: 'Not Found' }) : null),
    osvEmpty(),
  ]);
  const out = await checkRepos([repo('nf0', 'repo')], { fetch, sleep: noWait });
  assert.equal(out.repos[0].status, 'partial');
  assert.deepEqual(out.repos[0].notes, ["Other package lists may exist: GitHub's file list was not read."]);
});
