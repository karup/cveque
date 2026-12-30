// The library search, the same rules the library follows, so a word finds what
// it should and the cases in mock/search_cases.json are the test of it. The
// order of the ranks: equal, then the beginning of the whole text, then the
// beginning of a word, then one typing error from five letters on. Inside a
// rank: the name, the aliases, the tags and the id. The entities come before
// the products, unless a product's own name or alias equals the query; then
// the order (the lower first: order 1 is the newest release), then the name.

import { hitMatch } from '../local/product-names.js';

// Lower case, and a hyphen and a space are the same, so "log4j" and "log 4j"
// are one thing.
export function normalize(text) {
  return String(text ?? '')
    .toLowerCase()
    .replace(/[\s-]+/g, ' ')
    .trim();
}

// The edit distance, enough for "one typing error".
function distance(a, b) {
  if (a === b) return 0;
  const m = a.length;
  const n = b.length;
  if (Math.abs(m - n) > 1) return 2;
  const dp = [];
  for (let i = 0; i <= m; i++) dp[i] = [i];
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1)
      );
      // a transposition (two letters swapped) is one typing error
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + 1);
      }
    }
  }
  return dp[m][n];
}

// The names of one entry: its name, id, aliases, tags, and the text in brackets
// is a name of its own ("Sign-in (IAM)" also answers "iam").
export function fieldsOf(entry) {
  const out = [];
  const push = (v) => {
    if (v != null && v !== '') out.push(normalize(v));
  };
  push(entry.name);
  push(entry.id);
  push(entry.role);
  for (const a of entry.aliases || []) push(a);
  for (const t of entry.tags || []) push(t);
  const brackets = String(entry.name || '').match(/\(([^)]+)\)/g) || [];
  for (const g of brackets) push(g.replace(/[()]/g, ''));
  return out.filter(Boolean);
}

// How well one word matches one field: 0 equal, 1 the beginning of the whole
// text, 2 the beginning of a word, 3 one typing error from five letters on.
function wordTier(word, field) {
  if (!word || !field) return 9;
  if (field === word) return 0;
  if (field.startsWith(word)) return 1;
  if (field.split(' ').some((x) => x.startsWith(word))) return 2;
  if (word.length >= 5) {
    if (distance(field, word) <= 1) return 3;
    if (field.split(' ').some((x) => distance(x, word) <= 1)) return 3;
  }
  return 9;
}

// The tier of one word over all the fields of an entry: the best it can do.
function wordBest(word, fields) {
  let best = 9;
  for (const f of fields) best = Math.min(best, wordTier(word, f));
  return best;
}

// Every word must match, in any field. The tier is the best the whole query
// does against one field; when no single field carries the whole query but all
// words match, the entry still counts, at a lower tier.
function entryTier(q, words, fields) {
  for (const w of words) {
    if (wordBest(w, fields) === 9) return 9;
  }
  const whole = wordBest(q, fields);
  return whole === 9 ? 4 : whole;
}

/**
 * Why an entry was found, when it is not the name: the alias, tag, id or role
 * the query matched, in that order. null when the name (with its brackets,
 * which are names of their own) carries the query, so the box needs no note.
 */
export function whyOf(entry, text) {
  const q = normalize(text);
  if (!q) return null;
  const words = q.split(' ').filter(Boolean);
  const nameFields = [];
  const push = (v) => {
    const n = normalize(v);
    if (n) nameFields.push(n);
  };
  push(entry.name);
  for (const g of String(entry.name || '').match(/\(([^)]+)\)/g) || []) {
    push(g.replace(/[()]/g, ''));
  }
  if (entryTier(q, words, nameFields) !== 9) return null;
  let best = null;
  let bestTier = 9;
  const consider = (raw) => {
    if (raw == null || raw === '') return;
    const tier = entryTier(q, words, [normalize(raw)]);
    if (tier < bestTier) {
      bestTier = tier;
      best = raw;
    }
  };
  for (const a of entry.aliases || []) consider(a);
  for (const t of entry.tags || []) consider(t);
  consider(entry.id);
  consider(entry.role);
  return best;
}

// Does a product's own name or alias equal the whole query?
function exactName(entry, q) {
  const names = [entry.name, ...(entry.aliases || [])].map(normalize);
  return names.includes(q);
}

// The number of CVEs a product of the lookup must hold to stand before the
// entries the knowledge found by a tag, an id, a role or a typing error: a
// product with a few CVEs ("VMware (Emc)" with 2, "LDAP" with 2) is no
// better than the entry of the knowledge, and the box already says how many
// CVEs a product holds at the right.
export const STRONG_PRODUCT_MIN_CVES = 10;

// The product part of an id ("adobe:flash_player" reads "flash player"), the
// whole id when it carries no colon, with `_` read as a space. Exported for
// the `sure` decision of an option (env-page/options.js), which compares it
// like strongProduct does, but without the least number of CVEs.
export function ownName(id) {
  const text = String(id ?? '');
  const colon = text.indexOf(':');
  const part = colon === -1 ? text : text.slice(colon + 1);
  return normalize(part.replace(/_/g, ' '));
}

/**
 * Is one entry of the knowledge a strong match of the text? Its name, or a
 * name in its brackets, equals the text; or an alias of two or more words
 * equals the whole text ("oracle java se" is Java); or the entry is a product
 * we look up and the text stands in its name as whole words ("kernel" in
 * "Linux kernel", "windows server" in "Windows Server 2012"). A role ("Secrets
 * vault"), a longer word ("GitLab" for "git"), a one-word alias, a tag and a
 * typing error are not. Pure.
 */
export function strongEntry(entry, text) {
  const q = normalize(text);
  if (!q) return false;
  const name = String((entry && entry.name) || '');
  const names = [name, ...(name.match(/\(([^)]+)\)/g) || []).map((g) => g.replace(/[()]/g, ''))].map(normalize);
  if (names.includes(q)) return true;
  for (const alias of (entry && entry.aliases) || []) {
    const a = normalize(alias);
    if (a === q && a.split(' ').filter(Boolean).length >= 2) return true;
  }
  return !!(entry && entry.cpe && entry.cpe.length) && ` ${normalize(name)} `.includes(` ${q} `);
}

/**
 * Is one hit of the product search a strong match of the text: does its own
 * name (the product part of its id, or of one id in `also`, with `_` read as
 * a space) equal the whole text, or does the rule of the maker and the product
 * call it exact, and does it hold at least STRONG_PRODUCT_MIN_CVES CVEs? A
 * joined group answers through the id in `also` whose product part is the text
 * ("flash" finds adobe:flash_player through adobe:flash). Pure.
 */
export function strongProduct(hit, text) {
  const q = normalize(text);
  if (!q) return false;
  const cves = hit && typeof hit.cves === 'number' ? hit.cves : 0;
  if (cves < STRONG_PRODUCT_MIN_CVES) return false;
  const names = [hit && hit.id, ...((hit && hit.also) || [])].map(ownName);
  if (names.includes(q)) return true;
  return hitMatch(hit, text) === 'exact';
}

/**
 * search(entries, text) gives the entries in the order the library gives them.
 * entries carry {id, name, aliases, tags, order, product, entity}.
 */
export function search(entries, text) {
  const q = normalize(text);
  if (!q) return [];
  const words = q.split(' ').filter(Boolean);
  const scored = [];
  for (const entry of entries) {
    const fields = fieldsOf(entry);
    const tier = entryTier(q, words, fields);
    if (tier === 9) continue;
    // entities before products; a product whose own name or alias equals the
    // query is not demoted and comes first
    const isProduct = !!entry.product;
    const typeRank = isProduct ? (exactName(entry, q) ? -1 : 1) : 0;
    scored.push({ entry, tier, typeRank });
  }
  scored.sort((a, b) => {
    if (a.tier !== b.tier) return a.tier - b.tier;
    if (a.typeRank !== b.typeRank) return a.typeRank - b.typeRank;
    // `order` is the age of a release in the data: 1 is the NEWEST release
    // (Windows 11 26H2 is 1, Windows 10 22H2 is 7, Windows 10 1607 is 13), so
    // the lower order stands first and "windows 10" leads with 22H2, not with
    // the build of 2016. An entry without an order becomes 0 (knowledge.js)
    // and stands after those with one, as before.
    const oa = a.entry.order ?? 0;
    const ob = b.entry.order ?? 0;
    if ((oa === 0) !== (ob === 0)) return oa === 0 ? 1 : -1;
    if (oa !== ob) return oa - ob;
    return String(a.entry.name).localeCompare(String(b.entry.name));
  });
  return scored.map((s) => s.entry);
}