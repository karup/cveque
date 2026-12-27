// The product a repo is: pure functions, no DOM, no fetch. The environment
// data names the repos that hold a product's own code in two optional fields
// of an entry of "products": "repos", the GitHub repos (owner/name), and
// "repo_tags", what may stand before the version in its release tags. Older
// data without the fields gives null and no error. Nothing here asks anyone:
// the lookup of the env store and the check of "Your list" read it.

import { repoKey } from './address.js';

// The version a tag names, in full: at least two numbers, an optional letter
// and an optional p part, and nothing else. A pre-release, a branch, a commit
// or a tag of another part does not match.
const VERSION_RE = /^(\d+(?:[._-]\d+)+)([a-z])?(?:[._-]?(p\d+))?$/i;

/**
 * productOfRepo(products, owner, name) gives the product entry whose "repos"
 * holds owner/name, compared without case, or null. Never match by likeness:
 * a fork (me/php-src) is no product. Data without "repos" (older data) gives
 * null and no error. Pure.
 */
export function productOfRepo(products, owner, name) {
  if (!Array.isArray(products)) return null;
  if (typeof owner !== 'string' || typeof name !== 'string') return null;
  const want = owner.toLowerCase() + '/' + name.toLowerCase();
  for (const product of products) {
    if (!product || typeof product !== 'object') continue;
    const repos = product.repos;
    if (!Array.isArray(repos)) continue;
    for (const repo of repos) {
      if (typeof repo !== 'string') continue;
      if (repo.trim().toLowerCase() === want) return product;
    }
  }
  return null;
}

/**
 * versionOfTag(ref, starts) gives the version text a tag names, or null. Take
 * the longest of `starts` (compared without case) that `ref` begins with, or
 * nothing; the rest must match the version rule in full: at least two numbers,
 * an optional letter and an optional p part. "_" between numbers becomes ".";
 * "-" becomes "." only when the rest holds no "." and no "_". The letter and
 * the p part stay in lower case; the p part keeps a "-" or "." before it but
 * not a "_". A pre-release, a branch, a commit or a tag of another part is
 * null. Pure.
 */
export function versionOfTag(ref, starts) {
  if (typeof ref !== 'string' || ref === '') return null;
  let cut = -1;
  for (const start of Array.isArray(starts) ? starts : []) {
    if (typeof start !== 'string' || start === '') continue;
    if (start.length > ref.length) continue;
    if (ref.slice(0, start.length).toLowerCase() !== start.toLowerCase()) continue;
    if (start.length > cut) cut = start.length;
  }
  const rest = cut === -1 ? ref : ref.slice(cut);
  const match = VERSION_RE.exec(rest);
  if (!match) return null;
  let version = match[1].replace(/_/g, '.');
  if (!/[._]/.test(rest)) version = version.replace(/-/g, '.');
  if (match[2]) version += match[2].toLowerCase();
  if (match[3]) {
    // the p part keeps a "-" or "." before it, but not a "_"
    const before = rest.length - match[3].length;
    const sep = before > 0 ? rest[before - 1] : '';
    if (sep === '-' || sep === '.') version += sep;
    version += match[3].toLowerCase();
  }
  return version;
}

/**
 * tagExample(starts) gives a tag to show a person: the first of `starts` with
 * "1.2.3" after it, "1_2_3" when the first ends in "_"; "1.2.3" without
 * `starts`. Pure.
 */
export function tagExample(starts) {
  const list = (Array.isArray(starts) ? starts : []).filter((s) => typeof s === 'string' && s !== '');
  const first = list.length ? list[0] : null;
  if (first === null) return '1.2.3';
  return first + (first.endsWith('_') ? '1_2_3' : '1.2.3');
}

/**
 * tagExampleOf(products, product) gives the tag example to show a person for a
 * product the page holds: the tagExample of the "repo_tags" of the entry of the
 * data with the same id. A product the data does not hold gives "1.2.3". Pure.
 */
export function tagExampleOf(products, product) {
  const id = product && product.id;
  for (const entry of Array.isArray(products) ? products : []) {
    if (entry && entry.id === id) return tagExample(entry.repo_tags);
  }
  return tagExample(null);
}

// The ref of a lookup entry: the key of the repo, so the answer of the lookup
// maps back to the result it came from. Pure.
function refOf(repo) {
  if (typeof repo.key === 'string' && repo.key !== '') return repo.key;
  return repoKey(repo.owner, repo.name, repo.ref === undefined ? null : repo.ref);
}

/**
 * productAsks(repos, products) gives the systems for api.lookup: one entry
 * {ref, products, version} per repo that is a product, in the order of the
 * repos, with the names and the version of the data. A repo that is no product
 * gives no entry, and so does a product the data gives no names for: there is
 * nothing to ask, and withProducts says it could not be checked. Pure.
 */
export function productAsks(repos, products) {
  const out = [];
  for (const repo of Array.isArray(repos) ? repos : []) {
    if (!repo || typeof repo !== 'object') continue;
    const product = productOfRepo(products, repo.owner, repo.name);
    if (!product) continue;
    const names = Array.isArray(product.cpe) ? product.cpe : [];
    if (!names.length) continue;
    out.push({
      ref: refOf(repo),
      products: names,
      version: versionOfTag(repo.ref === undefined ? null : repo.ref, product.repo_tags),
    });
  }
  return out;
}

/**
 * withProducts(check, products, answer) gives a copy of the check in which
 * every result that is a product carries `product`: {id, name, version,
 * sure: [{cve, fixed}], maybe: [cve, ...]} from the answer of the lookup. An
 * answer that failed or refused (no answer at all, or no system for the repo)
 * gives `product: {id, name, version, failed: true}`, and so does an answer
 * whose products the data does not know: an empty list would read as clean.
 * The other results stand as they are, and the check is never changed. Pure.
 */
export function withProducts(check, products, answer) {
  const base = check && typeof check === 'object' ? check : {};
  const repos = Array.isArray(base.repos) ? base.repos : [];
  const systems = answer && Array.isArray(answer.systems) ? answer.systems : [];
  const out = {
    ...base,
    repos: repos.map((result) => {
      if (!result || typeof result !== 'object') return result;
      const product = productOfRepo(products, result.owner, result.name);
      if (!product) return result;
      const info = {
        id: product.id,
        name: product.name,
        version: versionOfTag(result.ref === undefined ? null : result.ref, product.repo_tags),
      };
      const ref = refOf(result);
      const entry = systems.find((s) => s && s.ref === ref);
      const unknown = entry && Array.isArray(entry.unknown_products) && entry.unknown_products.length > 0;
      if (!entry || unknown) return { ...result, product: { ...info, failed: true } };
      const sure = [];
      for (const row of Array.isArray(entry.affected) ? entry.affected : []) {
        if (!row || typeof row !== 'object' || typeof row.cve !== 'string') continue;
        sure.push({ cve: row.cve, fixed: row.fixed_in === undefined ? null : row.fixed_in });
      }
      const maybe = [];
      for (const m of Array.isArray(entry.maybe) ? entry.maybe : []) {
        if (!m || typeof m !== 'object' || typeof m.cve !== 'string') continue;
        if (maybe.indexOf(m.cve) === -1) maybe.push(m.cve);
      }
      return { ...result, product: { ...info, sure, maybe } };
    }),
  };
  return out;
}