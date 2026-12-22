// The version rules of the data files, exactly as tasks/data-40/data-files.md
// describes them ("Version comparison", "The version the user gave", "The
// verdict of one row", "Merging the rows of one CVE", the version form and the
// version line), proven with the 2,000 version cases of cases.json. Pure
// functions: no data, no DOM, no network. Nothing here invents a rule; where
// the description is silent the cases and the recorded answers are the
// authority and the tests say so.

// The separators of a version text: one or more of [._+-~()], and stray
// backslashes. A plain character class split, linear in the text length, so no
// expression can backtrack however odd the version is.
const SEPARATORS = /[._+\-~()\\]+/;

// A digit token longer than this is not a number the page reads (the limit of
// Python's int(), which the library compares with), so it is "anything else".
const MAX_DIGITS = 4300;

// The token kinds: n digits only, nl digits then letters, ln letters then
// digits, l letters only, x anything else.
const KIND_N = 'n';
const KIND_NL = 'nl';
const KIND_LN = 'ln';
const KIND_L = 'l';
const KIND_X = 'x';

// The letters of a mixed token ("rc1", "1a"): ASCII only, one class, linear.
const ASCII_LETTERS = /^[A-Za-z]+$/;

// Unicode decimal digits, the way Python's str.isdigit() reads them: "1.٠" is
// 1.0. The map from a digit character to its value is built once, by walking
// the code points and taking every run of \p{Nd} characters as 0 to 9.
let digitValues = null;

function buildDigitValues() {
  const map = new Map();
  let runStart = -1;
  for (let cp = 0x30; cp <= 0x1fbf4; cp++) {
    const ch = String.fromCodePoint(cp);
    const isDigit = /\p{Nd}/u.test(ch);
    if (isDigit) {
      if (runStart === -1) runStart = cp;
      map.set(ch, cp - runStart);
    } else if (runStart !== -1) {
      runStart = -1;
    }
  }
  return map;
}

function digitValue(ch) {
  if (digitValues === null) digitValues = buildDigitValues();
  const v = digitValues.get(ch);
  return v === undefined ? -1 : v;
}

// The digits of a token as a canonical ASCII string, leading zeros dropped
// ("007" is "7", "٠" is "0"). Returns null when a character is not a digit.
function canonicalDigits(text) {
  let out = '';
  for (const ch of text) {
    const v = digitValue(ch);
    if (v < 0) return null;
    out += String(v);
  }
  const trimmed = out.replace(/^0+/, '');
  return trimmed === '' ? '0' : trimmed;
}

// Is the whole text digits? Letters? (Unicode, as Python reads them.)
function allDigits(text) {
  for (const ch of text) if (digitValue(ch) < 0) return false;
  return text.length > 0;
}

function allLetters(text) {
  if (text.length === 0) return false;
  for (const ch of text) {
    if (!/\p{L}/u.test(ch)) return false;
  }
  return true;
}

// The token cache: the same version text is tokenised over and over (a row is
// judged at every candidate), so the tokens and the kind of every token text
// are remembered. The cache has an upper limit for memory; when it passes it
// it is emptied, which only costs time.
const MAX_CACHE_ENTRIES = 200000;
const tokenCache = new Map();
const infoCache = new Map();

function cachePut(cache, key, value) {
  if (cache.size >= MAX_CACHE_ENTRIES) cache.clear();
  cache.set(key, value);
  return value;
}

/** The tokens of a version text: split on the separators, empty tokens gone. */
export function tokenize(text) {
  const hit = tokenCache.get(text);
  if (hit !== undefined) return hit;
  const parts = String(text).trim().split(SEPARATORS);
  const out = [];
  for (const part of parts) if (part !== '') out.push(part);
  return cachePut(tokenCache, text, out);
}

/**
 * The kind of a token text and its parts: {kind, digits, letters}. digits is
 * the canonical ASCII digit string (for n, nl, ln), letters the letter part
 * (for nl, ln, l). A digit run longer than MAX_DIGITS is x, as the description
 * says. Never raises.
 */
export function tokenInfo(token) {
  const hit = infoCache.get(token);
  if (hit !== undefined) return hit;
  let out;
  if (allDigits(token)) {
    const digits = canonicalDigits(token);
    out = digits.length > MAX_DIGITS ? { kind: KIND_X, digits: null, letters: null } : { kind: KIND_N, digits, letters: null };
  } else if (allLetters(token)) {
    out = { kind: KIND_L, digits: null, letters: token.toLowerCase() };
  } else {
    // nl: a digit prefix then a letter suffix; ln: a letter prefix then a
    // digit suffix. Both are found by walking the token once.
    let i = 0;
    while (i < token.length && digitValue(token[i]) >= 0) i++;
    let j = token.length;
    while (j > 0 && digitValue(token[j - 1]) >= 0) j--;
    let kind = KIND_X;
    let digits = null;
    let letters = null;
    if (i > 0 && j === token.length && ASCII_LETTERS.test(token.slice(i))) {
      kind = KIND_NL;
      digits = canonicalDigits(token.slice(0, i));
      letters = token.slice(i).toLowerCase();
      if (digits.length > MAX_DIGITS) {
        kind = KIND_X;
        digits = null;
        letters = null;
      }
    } else if (j > 0 && i === 0 && ASCII_LETTERS.test(token.slice(0, j)) && allDigits(token.slice(j))) {
      kind = KIND_LN;
      letters = token.slice(0, j).toLowerCase();
      digits = canonicalDigits(token.slice(j));
      if (digits.length > MAX_DIGITS) {
        kind = KIND_X;
        digits = null;
        letters = null;
      }
    }
    out = { kind, digits, letters };
  }
  return cachePut(infoCache, token, out);
}

// Compare two canonical digit strings as numbers: the longer is the larger,
// equal lengths compare as text. Both are canonical, so this is exact.
function compareDigits(a, b) {
  if (a.length !== b.length) return a.length < b.length ? -1 : 1;
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

/**
 * compareVersions(a, b) gives -1, 0 or 1, or null when the two texts cannot be
 * compared safely. It never raises. The rules, in order, are the ones the
 * description gives: not text null; trim; ""/"*"/"-" null; equal texts 0;
 * split on the separators and pad the shorter token list with "0"; walk the
 * tokens, equal texts go on, n/nl compare numbers then letter parts (an empty
 * letter part is smaller), ln/ln need equal letter parts then compare numbers,
 * anything else null.
 */
export function compareVersions(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return null;
  const ta = a.trim();
  const tb = b.trim();
  if (ta === '' || ta === '*' || ta === '-') return null;
  if (tb === '' || tb === '*' || tb === '-') return null;
  if (ta === tb) return 0;
  const tokensA = tokenize(ta);
  const tokensB = tokenize(tb);
  if (tokensA.length === 0 || tokensB.length === 0) return null;
  const len = Math.max(tokensA.length, tokensB.length);
  for (let i = 0; i < len; i++) {
    const x = i < tokensA.length ? tokensA[i] : '0';
    const y = i < tokensB.length ? tokensB[i] : '0';
    if (x === y) continue;
    const ix = tokenInfo(x);
    const iy = tokenInfo(y);
    const xNum = ix.kind === KIND_N || ix.kind === KIND_NL;
    const yNum = iy.kind === KIND_N || iy.kind === KIND_NL;
    if (xNum && yNum) {
      const byNumber = compareDigits(ix.digits, iy.digits);
      if (byNumber !== 0) return byNumber;
      const lx = ix.kind === KIND_N ? '' : ix.letters;
      const ly = iy.kind === KIND_N ? '' : iy.letters;
      if (lx === ly) continue;
      if (lx === '') return -1;
      if (ly === '') return 1;
      return lx < ly ? -1 : 1;
    }
    if (ix.kind === KIND_LN && iy.kind === KIND_LN) {
      if (ix.letters !== iy.letters) return null;
      const byNumber = compareDigits(ix.digits, iy.digits);
      if (byNumber !== 0) return byNumber;
      continue;
    }
    return null;
  }
  return 0;
}

/**
 * normalizeVersion(value) gives the text a user typed, or null: not text null;
 * trimmed, empty after trimming null; a leading v or V before a digit removed
 * ("v1.25.3" is "1.25.3"); a lone v stays v.
 */
export function normalizeVersion(value) {
  if (typeof value !== 'string') return null;
  let text = value.trim();
  if (text === '') return null;
  if ((text[0] === 'v' || text[0] === 'V') && text.length > 1 && /\d/.test(text[1])) {
    text = text.slice(1);
  }
  return text;
}

/**
 * isBeginning(a, b): a is only the beginning of b, whole numbers token by
 * token: a's tokens are a proper text prefix of b's tokens, and every token of
 * b is a whole number. "8.0" is the beginning of "8.0.2"; "8.0" is not the
 * beginning of "8.01" (the second token differs as text) nor of "8.0.1a".
 */
export function isBeginning(a, b) {
  const ta = tokenize(a);
  const tb = tokenize(b);
  if (ta.length === 0 || ta.length >= tb.length) return false;
  for (let i = 0; i < ta.length; i++) if (ta[i] !== tb[i]) return false;
  return tb.every((token) => tokenInfo(token).kind === KIND_N);
}

// The exception for more precise versions: the same CVE lists, for this
// product, exact versions more precise than the row's field (its tokens are a
// text prefix of another exact version's tokens), so the CVE has said
// precisely which versions it means and a beginning that is not one of them is
// outside. precise is the set of the exact version texts of the same CVE for
// the same product, or null when the caller holds no such set.
export function morePreciseListed(precise, field) {
  if (!precise) return false;
  for (const other of precise) {
    if (other !== field && isBeginning(field, other)) return true;
  }
  return false;
}

function boundOf(text, incl) {
  const trimmed = typeof text === 'string' ? text.trim() : '';
  if (trimmed === '') return null;
  return { text: trimmed, incl: !!incl };
}

// What one limit says of the version: "in", "out" or "unknown". A limit that
// puts the version outside is unknown when the version is only the beginning
// of that limit and that is what decides it (rule 7 of the verdict).
function boundState(version, bound, lower, above) {
  let c = compareVersions(version, bound.text);
  if (c === null) return 'unknown';
  if (above && c === 0) c = 1; // the version just after the candidate text
  if (lower) {
    if (c > 0) return 'in';
    if (c === 0 && bound.incl) return 'in';
    return isBeginning(version, bound.text) ? 'unknown' : 'out';
  }
  if (c < 0 || (c === 0 && bound.incl)) return 'in';
  // equal is outside an excluding end, but "1.2" against "before 1.2.0" may
  // be the whole 1.2 line: the beginning decides here too
  return isBeginning(version, bound.text) ? 'unknown' : 'out';
}

const VERDICT_RANK = Object.freeze({ affected: 2, maybe: 1, no: 0 });
const WHY_ORDER = Object.freeze({ platform: 0, update: 1, version: 2 });

/**
 * judge(row, version, precise, above) answers what one affects row says about
 * one version: {verdict, why, fixed_in, last_affected}. verdict is affected,
 * maybe (with why: platform, update or version) or no; why is null except for
 * a maybe. version is the text the user gave, already normalised, or null; it
 * is trimmed here again and empty is none. precise is the optional set of the
 * exact version texts the same CVE names for the products of the system, for the exception
 * above. above is for a candidate that is "the version just after" its text:
 * a range limit the candidate text lands exactly on reads as above it, so an
 * inclusive end is outside and an exact version field still reads equal (the
 * recorded answers judge it so). Never raises.
 */
export function judge(row, version, precise = null, above = false) {
  if (!row || typeof row !== 'object') {
    return { verdict: 'no', why: null, fixed_in: null, last_affected: null };
  }
  const text = typeof version === 'string' ? version.trim() : '';
  const hasVersion = text !== '';
  const platform = !!row.platform;
  let update = typeof row.version_update === 'string' ? row.version_update.trim() : '';
  if (update === '' || update === '*' || update === '-') update = null;
  const start = boundOf(row.start, row.start_incl);
  const end = boundOf(row.end, row.end_incl);

  let inside; // "in", "unknown" or "out"
  if (start || end) {
    if (!hasVersion) {
      inside = 'unknown';
    } else {
      const lo = start ? boundState(text, start, true, above) : 'in';
      const hi = end ? boundState(text, end, false, above) : 'in';
      if (lo === 'out' || hi === 'out') inside = 'out';
      else if (lo === 'unknown' || hi === 'unknown') inside = 'unknown';
      else inside = 'in';
    }
  } else {
    const field = typeof row.version === 'string' ? row.version.trim() : '';
    if (field === '' || field === '*') {
      inside = 'in';
    } else if (field === '-') {
      inside = 'unknown';
    } else if (!hasVersion) {
      inside = 'unknown';
    } else {
      const c = compareVersions(text, field);
      if (c === 0) {
        inside = 'in';
      } else if (c === null) {
        inside = 'unknown';
      } else if (isBeginning(text, field) || isBeginning(field, text)) {
        // one of the two is only the beginning of the other, unless the CVE
        // lists more precise exact versions, when it has said precisely which
        // versions it means and this is outside.
        inside = morePreciseListed(precise, field) ? 'out' : 'unknown';
      } else {
        inside = 'out';
      }
    }
  }

  // The fix candidate and the last affected version: the row's upper limit,
  // exclusive and above the version (the fix), or inclusive and at or above
  // the version (the last version the row names as affected).
  let fixedIn = null;
  let lastAffected = null;
  if (end && hasVersion) {
    let c = compareVersions(text, end.text);
    if (above && c === 0) c = 1;
    if (!end.incl && c === -1) fixedIn = end.text;
    else if (end.incl && (c === -1 || c === 0)) lastAffected = end.text;
  }

  // The verdict, in the order the description gives: outside is no with no
  // reason and no fix; then platform; then an update the version does not end
  // with; then inside unknown; else affected.
  let verdict;
  let why = null;
  if (inside === 'out') {
    verdict = 'no';
    fixedIn = null;
    lastAffected = null;
  } else if (platform) {
    verdict = 'maybe';
    why = 'platform';
  } else if (update !== null && !text.endsWith(update)) {
    verdict = 'maybe';
    why = 'update';
  } else if (inside === 'unknown') {
    verdict = 'maybe';
    why = 'version';
  } else {
    verdict = 'affected';
  }
  return { verdict, why, fixed_in: fixedIn, last_affected: lastAffected };
}

/**
 * better(a, b) picks the better judgement of two for one CVE: affected beats
 * maybe, maybe beats no; of two maybes the earlier reason in platform, update,
 * version. The winner keeps its verdict, reason and fix; between equals the
 * fix is the smaller one there is. The last affected version is the larger one
 * there is, whoever wins. Texts that cannot be compared keep the first.
 */
export function better(a, b) {
  const last = pick(a.last_affected, b.last_affected, 1);
  let order = VERDICT_RANK[b.verdict] - VERDICT_RANK[a.verdict];
  if (order === 0 && a.verdict === 'maybe') order = WHY_ORDER[a.why] - WHY_ORDER[b.why];
  const wins = order > 0 ? b : a;
  const fix = order === 0 ? pick(a.fixed_in, b.fixed_in, -1) : wins.fixed_in;
  return { verdict: wins.verdict, why: wins.why, fixed_in: fix, last_affected: last };
}

// The one of two version texts that lies in the wanted direction; the other
// when one is missing.
function pick(a, b, direction) {
  if (a == null) return b ?? null;
  if (b == null) return a;
  return compareVersions(b, a) === direction ? b : a;
}

/** bestOf(judgements) folds all rows of one CVE with better. No rows means no. */
export function bestOf(judgements) {
  let best = null;
  for (const j of judgements) best = best === null ? j : better(best, j);
  return best && best.verdict !== 'no' ? best : { verdict: 'no', why: null, fixed_in: null, last_affected: null };
}

/**
 * versionFormFit(version, form) says whether a version fits a product's
 * version form and what text it completes to: form is the versions field of
 * the knowledge ({starts, add}); a version that begins with one of the starts
 * texts is taken as it is, otherwise each add text is put in front of it and
 * tried again. Gives {ok, used}: ok false when it fits none; used the
 * completed text, or null when there is no version to fit.
 */
export function versionFormFit(version, form) {
  const texts = (list) => (Array.isArray(list) ? list.filter((t) => typeof t === 'string' && t !== '') : []);
  const starts = texts(form && form.starts);
  if (starts.length === 0 || version == null) return { ok: true, used: version ?? null };
  const fits = (text) => starts.some((start) => text.startsWith(start));
  if (fits(version)) return { ok: true, used: version };
  for (const add of texts(form.add)) {
    if (fits(add + version)) return { ok: true, used: add + version };
  }
  return { ok: false, used: null };
}

/**
 * versionLineWidth(text) gives the width of the version line: three numbers
 * when the version has four or more (a Windows 10.0.26100.x), two otherwise,
 * one for a lone major.
 */
export function versionLineWidth(text) {
  const count = tokenize(text).length;
  return count >= 4 ? 3 : count >= 2 ? 2 : 1;
}

/**
 * inVersionLine(candidate, version) says whether a candidate version is in
 * the version line of the version: the first numbers of both, as many as the
 * version's line has, compare as equal ("8" and "8.0.1" are in the 8.0 line).
 */
export function inVersionLine(candidate, version) {
  const width = versionLineWidth(version);
  const line = (text) => tokenize(text).slice(0, width).join('.');
  return compareVersions(line(candidate), line(version)) === 0;
}
