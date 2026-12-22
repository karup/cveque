// The library search, the same rules the library follows, so a word finds what
// it should and the cases in mock/search_cases.json are the test of it. The
// order of the ranks: equal, then the beginning of the whole text, then the
// beginning of a word, then one typing error from five letters on. Inside a
// rank: the name, the aliases, the tags and the id. The entities come before
// the products, unless a product's own name or alias equals the query; then the
// order (higher first), then the name.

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
    const oa = a.entry.order ?? 0;
    const ob = b.entry.order ?? 0;
    if (oa !== ob) return ob - oa;
    return String(a.entry.name).localeCompare(String(b.entry.name));
  });
  return scored.map((s) => s.entry);
}