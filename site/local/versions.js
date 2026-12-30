// The version rules of the data files, exactly as docs/data-files.md of the
// library (cveque-lib) describes them ("Version
// comparison" with the marked token "nm", "The patch mark: a version that is
// base and patch", "The version the user gave", "Another numbering", "The
// verdict of one row", "Merging the rows of one CVE", the version form and the
// version line), proven with the version cases of cases.json and the recorded
// answers of the library. The reference is the library code itself
// (versions.py): where the description and the code differ, the code is right.
// Pure functions: no data, no DOM, no network. Nothing here invents a rule;
// where the description is silent the cases and the recorded answers are the
// authority and the tests say so.

// A version text an answer gives out is cleaned of the CPE writing: every
// backslash and a separator run the text ends in. The parentheses of the
// version notation stay, so only `. _ + - ~` and the backslash are stripped
// at the end.
const TRAILING_SEPARATORS = /[._+\-~\\]+$/;

// A leading word "build" or "version" before a digit is the same kind of
// prefix as the leading v ("Build 11305", "version 1.2").
const LEADING_WORD_RE = /^(?:build|version)\s*(?=\d)/i;

// The separators of a version text: one or more of [._+-~()], and stray
// backslashes. A plain character class split, linear in the text length, so no
// expression can backtrack however odd the version is.
const SEPARATORS = /[._+\-~()\\]+/;

// The separators the patch mark allows between the base and the p: the same
// class as the version separators, without the stray backslash (the library's
// _BASE_PATCH_RE). A backslash in the base stays part of the base.
const PATCH_SEPARATORS = /[._+\-~()]/;

// A hyphen that is followed by a digit: the mark of a package version, where
// the part from the hyphen on is the number of the package, not of the
// program ("2.4.52-1ubuntu4", "2.4.52-3.el9", "2.4.52-1~deb12u1"). The
// library's _PACKAGE_HYPHEN_RE, with \p{Nd} for its \d, the digits of this
// file are read the same way.
const PACKAGE_HYPHEN_RE = /-(?=\p{Nd})/u;

// A date at the beginning ("2024-10-05", an Android patch level): its hyphens
// are part of it, and the search for a package hyphen starts after it. The
// library's _DATE_RE. When a digit stands right after the day, the date stops
// before it ("2026-02-051" is the date "2026-02" and the package "051").
const DATE_RE = /^\p{Nd}{4}-\p{Nd}{2}(?:-\p{Nd}{2})?(?!\p{Nd})/u;

// A digit token longer than this is not a number the page reads (the limit of
// Python's int(), which the library compares with), so it is "anything else".
const MAX_DIGITS = 4300;

// The token kinds: n digits only, nm digits then 1 to 6 letters then digits
// (a mark: "7p1", "4rc1", "0u3"), nl digits then letters, ln letters then
// digits, l letters only, x anything else.
const KIND_N = 'n';
const KIND_NM = 'nm';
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
 * The kind of a token text and its parts: {kind, digits, letters}, and for a
 * marked token (nm) also {last}: digits is the canonical ASCII digit string
 * (for n, nl, ln the number; for nm the leading number), letters the letter
 * part (for nl, ln, l, nm), last the trailing number of an nm token. A digit
 * run longer than MAX_DIGITS is x, as the description says; the numbers of a
 * marked token are read by the digits themselves, of any length, so a very
 * long run neither raises nor turns such a token x. Never raises.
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
    // nm: a digit prefix, 1 to 6 letters and a digit suffix ("7p1"); nl: a
    // digit prefix then a letter suffix; ln: a letter prefix then a digit
    // suffix. All are found by walking the token once.
    let i = 0;
    while (i < token.length && digitValue(token[i]) >= 0) i++;
    let j = token.length;
    while (j > 0 && digitValue(token[j - 1]) >= 0) j--;
    let kind = KIND_X;
    let digits = null;
    let letters = null;
    let last = null;
    if (i > 0 && j > i && j < token.length && j - i <= 6 && ASCII_LETTERS.test(token.slice(i, j))) {
      kind = KIND_NM;
      digits = canonicalDigits(token.slice(0, i));
      letters = token.slice(i, j).toLowerCase();
      last = canonicalDigits(token.slice(j));
    } else if (i > 0 && j === token.length && ASCII_LETTERS.test(token.slice(i))) {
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
    out = last === null ? { kind, digits, letters } : { kind, digits, letters, last };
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
 * compared safely. It never raises. Letter case never decides: the tokens are
 * compared in lower case, so "15.2(5)E" and "15.2(5)e" are the same version.
 * The rules, in order, are the ones the description gives: not text null;
 * trim; ""/"*"/"-" null; equal texts 0; split on the separators, lower case
 * every token, and pad the shorter token list with "0"; walk the tokens,
 * equal texts go on, a marked token (nm, "7p1") compares by its leading number
 * only after an earlier equal pair and only against a mark, a plain number or
 * a number with letters (equal leading numbers and the same letters: the last
 * numbers decide, else null), n/nl compare numbers then letter parts (an empty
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
    // the tokens in lower case, the padding "0" too: letter case never decides
    const x = (i < tokensA.length ? tokensA[i] : '0').toLowerCase();
    const y = (i < tokensB.length ? tokensB[i] : '0').toLowerCase();
    if (x === y) continue;
    const ix = tokenInfo(x);
    const iy = tokenInfo(y);
    // A token with a mark ("7p1") compares by its leading number, and only
    // after an earlier token pair was compared and equal: reaching this pair
    // at i > 0 means every pair before it went on as equal, and as the first
    // token the mark is null (another numbering, a Windows "22h2" against
    // "10.0.19045"). The other token must be a mark, a plain number or a
    // number with letters; anything else is null. The leading numbers decide
    // when they differ; equal and both marks with the same letters: the last
    // numbers decide; everything else is null, nobody knows here whether the
    // mark means before or after.
    if (ix.kind === KIND_NM || iy.kind === KIND_NM) {
      const whole = (k) => k === KIND_N || k === KIND_NL;
      if (i === 0 || !(whole(ix.kind) || ix.kind === KIND_NM) || !(whole(iy.kind) || iy.kind === KIND_NM)) {
        return null;
      }
      const byLead = compareDigits(ix.digits, iy.digits);
      if (byLead !== 0) return byLead;
      if (ix.kind === KIND_NM && iy.kind === KIND_NM && ix.letters === iy.letters) {
        const byLast = compareDigits(ix.last, iy.last);
        if (byLast !== 0) return byLast;
        continue; // the pair is equal: the walk goes on
      }
      return null;
    }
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
 * ("v1.25.3" is "1.25.3"); a leading word "build" or "version" before a digit
 * removed, in any case ("Build 11305" is "11305", "version 1.2" is "1.2"); a
 * lone v stays v.
 */
export function normalizeVersion(value) {
  if (typeof value !== 'string') return null;
  let text = value.trim();
  if (text === '') return null;
  if ((text[0] === 'v' || text[0] === 'V') && text.length > 1 && /\d/.test(text[1])) {
    text = text.slice(1);
  }
  const word = LEADING_WORD_RE.exec(text);
  if (word !== null) text = text.slice(word[0].length);
  return text === '' ? null : text;
}

// The patch mark of a version: "base p<n>", the letter p in any case and at
// most 9 digits after it, with the base ending in a digit and any run of the
// separators [._+-~()] between the two ("9.7p1", "4.2.8-p15", "2.4.6-P1").
// The part before the p is the base and the number after it is the patch. A
// base that ends in no digit is no mark of this form ("jakarta-p6" is a word
// and a number, not a version and a patch), and so is a mark whose letters are
// not p ("sp21"). Not text is null; never raises.
export function patchSplit(text) {
  if (typeof text !== 'string') return null;
  const t = text.trim();
  if (t === '') return null;
  // the digit run at the end, as Python's \d reads it; more than 9 digits is
  // no patch (the run is walked at most 10 steps to tell the two apart)
  let end = t.length;
  let count = 0;
  while (end > 0 && count < 10 && digitValue(t[end - 1]) >= 0) {
    end--;
    count++;
  }
  if (count === 0 || count > 9) return null;
  if (end === 0) return null; // the whole text is digits: no mark
  const at = end - 1;
  if (t[at] !== 'p' && t[at] !== 'P') return null;
  // the separators between the base and the p, then the base must end in a
  // digit (the library's ^.*\d before the separator run)
  let i = at - 1;
  while (i >= 0 && PATCH_SEPARATORS.test(t[i])) i--;
  if (i < 0 || digitValue(t[i]) < 0) return null;
  return { base: t.slice(0, i + 1), patch: Number(canonicalDigits(t.slice(end))) };
}

// The patch an update names, or null for any other update: "p3", "P02" or
// "patch3" (any case, at most 9 digits, leading zeros ignored) is the plain
// form; "p2-rc1" or "patch1-4" is the form with a mark after the number. The
// same limit of 9 digits holds for the update.
export function patchUpdate(update) {
  if (typeof update !== 'string') return null;
  let m = /^(?:patch|p)(\p{Nd}{1,9})$/iu.exec(update);
  if (m !== null) return { kind: 'p', n: Number(canonicalDigits(m[1])) };
  m = /^(?:patch|p)(\p{Nd}{1,9})-.+$/iu.exec(update);
  if (m !== null) return { kind: 'p-suffix', n: Number(canonicalDigits(m[1])) };
  return null;
}

// The bases the exact rows of one CVE name a patch of: an exact row (no
// range, a real version) whose update is "p<n>" or "patch<n>" (any case, at
// most 9 digits) names a patch of that version, and the row's version text is
// the base it names. The rows with a range and the rows whose update carries
// a mark after the number ("p2-rc1") name none. The lookup and the update
// advice gather these as patched_bases, the sets the judge reads for the row
// without an update. rows are the affects rows of one CVE.
export function patchedBases(rows) {
  const out = new Set();
  for (const row of rows) {
    if (!row || typeof row !== 'object') continue;
    const start = typeof row.start === 'string' ? row.start.trim() : '';
    const end = typeof row.end === 'string' ? row.end.trim() : '';
    if (start !== '' || end !== '') continue;
    const field = typeof row.version === 'string' ? row.version.trim() : '';
    if (field === '') continue;
    const update = typeof row.version_update === 'string' ? row.version_update.trim() : '';
    const upd = patchUpdate(update);
    if (upd !== null && upd.kind === 'p') out.add(field);
  }
  return out;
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
// text prefix of another exact version's tokens) in the same version line, so
// the CVE has said precisely which versions it means and a beginning that is
// not one of them is outside. The same version in another writing (7.0.0 beside
// 7.0) says nothing more. precise is the set of the exact version texts of
// the same CVE for the same product, or null when the caller holds no such set.
export function morePreciseListed(precise, field) {
  if (!precise) return false;
  for (const other of precise) {
    if (other === field || !isBeginning(field, other) || !inVersionLine(other, field)) continue;
    if (compareVersions(other, field) !== 0) return true;
  }
  return false;
}

// One token as a whole number: its canonical digit string, or null when the
// token is no whole number (a digit run longer than Python's int() takes is
// no number we can place, as _leading_number in the library).
function wholeNumber(token) {
  const info = tokenInfo(token);
  return info.kind === KIND_N ? info.digits : null;
}

// The first whole-number token of a version's tokens as its canonical digit
// string, or null. A canonical string reads the size without a big integer:
// three digits or fewer is below 1000 (and below 100 at two digits or fewer),
// four or more is 1000 or more.
function firstWhole(tokens) {
  return tokens.length === 0 ? null : wholeNumber(tokens[0]);
}

// How many tokens of a version are whole numbers, as the library counts them
// with str.isdigit().
function wholeCount(tokens) {
  let count = 0;
  for (const token of tokens) if (allDigits(token)) count++;
  return count;
}

/**
 * otherNumbering(text, limit) is true when text and limit are in another
 * numbering, so comparing them says nothing about the version. It is true
 * when text has a first number below 1000 and at least two numbers ("11.3",
 * "15.1.2") and limit has a first number of 1000 or more ("10509",
 * "2023.0.6"); or when text is one whole number of 1000 or more ("11305") and
 * limit has a first number below 1000 and at least two numbers. A year
 * numbering against an old small one ("2023.1" typed, "0.77" in the data) is
 * not in it: years follow small numbers, that "no" stays. Not text is false.
 */
export function otherNumbering(text, limit) {
  if (typeof text !== 'string' || typeof limit !== 'string') return false;
  const tTokens = tokenize(text);
  const lTokens = tokenize(limit);
  const tFirst = firstWhole(tTokens);
  const lFirst = firstWhole(lTokens);
  if (tFirst === null || lFirst === null) return false;
  const tCount = wholeCount(tTokens);
  const lCount = wholeCount(lTokens);
  // a small-numbered version against a numbering of 1000 or more
  if (tFirst.length <= 3 && tCount >= 2 && lFirst.length >= 4) return true;
  // one whole number of 1000 or more against a small-numbered version
  if (tTokens.length === 1 && tFirst.length >= 4 && lFirst.length <= 3 && lCount >= 2) {
    return true;
  }
  return false;
}

/**
 * foreignNumbering(candidate, version) is true when candidate is numbered
 * like another product: from the second place on it carries a whole number of
 * 1000 or more where version carries a whole number below 100. The first
 * number is not looked at (a large first number is otherNumbering's
 * business), and a place the version does not hold counts for none. Not text
 * is never flagged.
 */
export function foreignNumbering(candidate, version) {
  if (typeof candidate !== 'string' || typeof version !== 'string') return false;
  const cTokens = tokenize(candidate);
  const vTokens = tokenize(version);
  for (let i = 1; i < cTokens.length; i++) {
    if (i >= vTokens.length) break;
    const number = wholeNumber(cTokens[i]);
    if (number === null || number.length <= 3) continue; // below 1000, or not whole
    const own = wholeNumber(vTokens[i]);
    if (own !== null && own.length <= 2) return true; // the version holds a number below 100
  }
  return false;
}

// The shape of a model number: one number of 2 to 6 digits, at most two letters
// directly behind it and at most "-" and one letter after that ("60F", "9300",
// "410", "2000s", "5506-x"). A dot, a second number or another sign makes it a
// version ("9.0", "22h2", "8u351", "2024-10-05").
const MODEL_NUMBER_RE = /^[0-9]{2,6}[a-zA-Z]{0,2}(?:-[a-zA-Z])?$/;

/**
 * isModelNumber(version, known) is true when version is a model of the box and
 * no version: "FortiGate 60F" holds the model 60F, and the newest FortiOS in
 * the records is 8.x, so 60 is "newer than every repair" and the page would say
 * that nothing applies - a wrong all-clear. The text, trimmed and without a
 * leading v or V (the normalizeVersion helper strips it), is ONE number of 2 to
 * 6 digits, with at most two letters a-z directly behind it and at most "-" and
 * one letter after that; a dot, a second number or another sign makes it a
 * version. A bare number from 1990 to 2100 is a year and no model ("2023";
 * "2000s" with its letter is a model form). And known, the biggest first number
 * of the versions the records name for the product, is a number, the first
 * number is more than twice known, and at least 20 above it ("60" against 8 is
 * a model; "19c" against 23, "170" against 159 and "30" against 21 are
 * versions). Not text is false; never raises.
 */
export function isModelNumber(version, known) {
  if (typeof version !== 'string') return false;
  const text = normalizeVersion(version);
  if (text === null || !MODEL_NUMBER_RE.test(text)) return false;
  const digits = /^[0-9]+/.exec(text)[0];
  // a bare number from 1990 to 2100 is a year and no model
  if (text === digits) {
    const year = Number(digits);
    if (year >= 1990 && year <= 2100) return false;
  }
  if (typeof known !== 'number' || !Number.isFinite(known)) return false;
  const first = Number(digits);
  return first > 2 * known && first - known >= 20;
}

function boundOf(text, incl) {
  const trimmed = typeof text === 'string' ? text.trim() : '';
  if (trimmed === '') return null;
  return { text: trimmed, incl: !!incl };
}

// What one limit says of the version: "in", "out" or "unknown". A limit that
// puts the version outside is unknown when the version is only the beginning
// of that limit or is in another numbering with it, and that is what decides
// it (rule 7 of the verdict, and the other_numbering rule).
function boundState(version, bound, lower, above) {
  let c = compareVersions(version, bound.text);
  if (c === null) return 'unknown';
  if (above && c === 0) c = 1; // the version just after the candidate text
  if (lower) {
    if (c > 0) return 'in';
    if (c === 0 && bound.incl) return 'in';
    return isBeginning(version, bound.text) || otherNumbering(version, bound.text)
      ? 'unknown'
      : 'out';
  }
  if (c < 0 || (c === 0 && bound.incl)) return 'in';
  // equal is outside an excluding end, but "1.2" against "before 1.2.0" may
  // be the whole 1.2 line: the beginning decides here too
  return isBeginning(version, bound.text) || otherNumbering(version, bound.text)
    ? 'unknown'
    : 'out';
}

const VERDICT_RANK = Object.freeze({ affected: 2, maybe: 1, no: 0 });
const WHY_ORDER = Object.freeze({ platform: 0, update: 1, version: 2 });

// What an exact row (no range) says of a version, the rules above: equal is
// inside, incomparable inside unknown, different outside unless one of the
// two is only the beginning of the other (the precise exception) or the two
// are in another numbering.
function exactRowInside(text, field, precise, update) {
  const c = compareVersions(text, field);
  if (c === 0) return 'in';
  if (c === null) return 'unknown';
  if (isBeginning(text, field) || isBeginning(field, text)) {
    // one of the two is only the beginning of the other, unless the CVE
    // lists more precise exact versions in the same line, when it has
    // said precisely which versions it means and this is outside.
    return morePreciseListed(precise, field) ? 'out' : 'unknown';
  }
  if (otherNumbering(text, field)) {
    // a version in another numbering is a maybe, never a wrong "no";
    // unless this row's update is exactly the text typed, which names
    // the version and fits the update: affected
    return update !== null && text === update ? 'in' : 'unknown';
  }
  return 'out';
}

/**
 * packageBase(text) gives the version before the first hyphen that is followed
 * by a digit, or null when the text holds no such hyphen: "2.4.52-1ubuntu4"
 * gives "2.4.52". A patch mark ("2.4.7-p3", a letter after the hyphen), a
 * longer number ("5.2.14.1"), a letter ("1.0.2k") and a date ("2024-10-05")
 * give none. The search starts after a date at the beginning of the text, so
 * the hyphens of "2024-10-05" stay part of it. Not text is null; never raises.
 */
export function packageBase(text) {
  if (typeof text !== 'string') return null;
  const date = DATE_RE.exec(text);
  const from = date !== null ? date[0].length : 0;
  // the first hyphen that is followed by a digit, in what stands after the
  // date; the base is what stands before it, trimmed, and nothing when the
  // text begins with that hyphen
  const at = text.slice(from).search(PACKAGE_HYPHEN_RE);
  if (at === -1) return null;
  const base = text.slice(0, from + at).trim();
  return base === '' ? null : base;
}

/**
 * judge(row, version, precise, above, patched) answers what one affects row says about
 * one version: {verdict, why, fixed_in, last_affected}. verdict is affected,
 * maybe (with why: platform, update or version) or no; why is null except for
 * a maybe. version is the text the user gave, already normalised, or null; it
 * is trimmed here again and empty is none. precise is the optional set of the
 * exact version texts the same CVE names for this product, for the exception
 * above. above is for a candidate that is "the version just
 * after" its text: a range limit the candidate text lands exactly on reads as
 * above it, so an inclusive end is outside; the exact version field and the
 * two bounds of the answer (fixed_in, last_affected) read the candidate as it
 * is, as the library's judge does. patched is the optional set of the bases
 * the exact rows of the same CVE name a patch of (patched_bases), read only
 * by a "base p<n>" version against an exact row without an update.
 *
 * A version that carries a package part ("2.4.52-1ubuntu4": the part from
 * the first hyphen before a digit on is the number of the package, not of
 * the program) is never outside a row that holds the version it packages:
 * whether the package holds the repair cannot be known, so the answer is a
 * maybe, reason update. A row the packaged version is outside of (it ends
 * before it) stays a no, and an above judgement knows no package part. A
 * row that writes the same version with such a hyphen ("before 13.1-49.15",
 * NetScaler, or "7.1.1-15", ImageMagick) counts it as its maker does: it
 * decides. Never raises.
 */
export function judge(row, version, precise = null, above = false, patched = null) {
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

  // The patch mark: a "base p<n>" version is read against a row that names
  // the base before the rules above, and only for the letter p. A row whose
  // exact version is not the base (or carries no version) and any other
  // update: the rules above answer, unchanged.
  const mark = hasVersion ? patchSplit(text) : null;
  const field = typeof row.version === 'string' ? row.version.trim() : '';

  let inside; // "in", "unknown" or "out"
  let updateMet = false;
  if (
    mark !== null &&
    start === null &&
    end === null &&
    field !== '' &&
    field !== '*' &&
    field !== '-'
  ) {
    // The patch rule of an exact row whose version is the base: the same
    // number is inside (and the update is the patch the version carries), a
    // number above the row's is outside, a number below it or no gathered
    // patch of the base leaves the row to the rules below, and any other
    // update or a version that is not the base leaves it to them too.
    let answer = null; // [inside, updateMet], or null for the rules below
    if (compareVersions(mark.base, field) === 0) {
      if (update === null) {
        // no update: outside when the same CVE names a patch of this base
        // in an exact row of its own (the gathered bases, by their text)
        if (patched !== null && patched.has(field)) answer = ['out', false];
      } else {
        const upd = patchUpdate(update);
        if (upd !== null) {
          if (upd.kind === 'p') {
            if (upd.n === mark.patch) answer = ['in', true];
            else if (mark.patch > upd.n) answer = ['out', false];
            // below: the row can mean "before p<n+1>" and a lower patch is
            // then affected: the rules below answer, never a wrong "no"
          } else if (mark.patch > upd.n) {
            // "p<n>-<something>" (p2-rc1, p1-beta1): above is outside
            answer = ['out', false];
          }
        }
      }
    }
    if (answer !== null) {
      inside = answer[0];
      updateMet = answer[1];
    } else {
      inside = exactRowInside(text, field, precise, update);
    }
  } else if (mark !== null && (start !== null || end !== null)) {
    // a range at the base: an end equal to the base and excluded puts the
    // version outside (base+patch comes after the base), an included one is
    // inside unknown; a start equal to the base, inclusive or excluded, is
    // met (base+patch is above the base). The other limit reads as usual.
    const lo =
      start !== null && compareVersions(start.text, mark.base) === 0
        ? 'in'
        : start !== null
          ? boundState(text, start, true, above)
          : 'in';
    const hi =
      end !== null && compareVersions(end.text, mark.base) === 0
        ? end.incl
          ? 'unknown'
          : 'out'
        : end !== null
          ? boundState(text, end, false, above)
          : 'in';
    if (lo === 'out' || hi === 'out') inside = 'out';
    else if (lo === 'unknown' || hi === 'unknown') inside = 'unknown';
    else inside = 'in';
  } else if (start || end) {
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
    if (field === '' || field === '*') {
      inside = 'in';
    } else if (field === '-') {
      inside = 'unknown';
    } else if (!hasVersion) {
      inside = 'unknown';
    } else {
      inside = exactRowInside(text, field, precise, update);
    }
  }

  // The fix candidate and the last affected version: the row's upper limit,
  // exclusive and above the version (the fix), or inclusive and at or above
  // the version (the last version the row names as affected). The library
  // reads these two without the "just past" reading: past moves the range
  // limits alone (the _limit rule), never these.
  let fixedIn = null;
  let lastAffected = null;
  if (end && hasVersion) {
    const c = compareVersions(text, end.text);
    if (!end.incl && c === -1) fixedIn = end.text;
    else if (end.incl && (c === -1 || c === 0)) lastAffected = end.text;
  }

  // The verdict, in the order the description gives: outside is no with no
  // reason and no fix; then platform; then an update the version does not end
  // with (the patch mark carries the same number as the update: it ends with
  // it by the rule above); then inside unknown; else affected.
  let verdict;
  let why = null;
  if (inside === 'out') {
    // A package version is not outside a row that holds the version it
    // packages, see the note above; only this one step, the base has no
    // package part. The row that writes the packaged version itself with
    // such a hyphen decides, and the packaged version outside of the row
    // keeps the "no".
    const packaged = above ? null : packageBase(text);
    if (
      packaged !== null &&
      !['version', 'end'].some((name) => compareVersions(packaged, packageBase(storedText(row[name]))) === 0) &&
      judge(row, packaged, precise, above, patched).verdict !== 'no'
    ) {
      return {
        verdict: 'maybe',
        why: platform ? 'platform' : 'update',
        fixed_in: fixedIn,
        last_affected: lastAffected,
      };
    }
    verdict = 'no';
    fixedIn = null;
    lastAffected = null;
  } else if (platform) {
    verdict = 'maybe';
    why = 'platform';
  } else if (update !== null && !updateMet && !text.endsWith(update)) {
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
 * version wins outright, reason and fix. When the reason does not decide (or
 * the verdict is not a maybe) the verdict and the reason stay and the fix is
 * the smaller of the two by compare_versions, or the only one there is, so the
 * answer names the first fix whatever the order of the rows. The last affected
 * version is the larger one there is, whoever wins. Texts that cannot be
 * compared keep the candidate they already have.
 */
export function better(a, b) {
  const last = pick(a.last_affected, b.last_affected, 1);
  const order = VERDICT_RANK[b.verdict] - VERDICT_RANK[a.verdict];
  if (order !== 0) {
    const wins = order > 0 ? b : a;
    return { verdict: wins.verdict, why: wins.why, fixed_in: wins.fixed_in, last_affected: last };
  }
  if (a.verdict === 'maybe') {
    if (a.why == null) {
      return { verdict: b.verdict, why: b.why, fixed_in: b.fixed_in, last_affected: last };
    }
    if (b.why != null && WHY_ORDER[b.why] < WHY_ORDER[a.why]) {
      return { verdict: b.verdict, why: b.why, fixed_in: b.fixed_in, last_affected: last };
    }
  }
  if (b.fixed_in && (!a.fixed_in || compareVersions(b.fixed_in, a.fixed_in) === -1)) {
    return { verdict: a.verdict, why: a.why, fixed_in: b.fixed_in, last_affected: last };
  }
  return { verdict: a.verdict, why: a.why, fixed_in: a.fixed_in, last_affected: last };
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

// The first `width` tokens of a version text joined with dots, or null when
// the text has no tokens (the library's version_line).
function versionLineOf(text, width) {
  const tokens = tokenize(text);
  if (tokens.length === 0) return null;
  return tokens.slice(0, width).join('.');
}

/**
 * sameWalkLine(version, lineVersion) says whether version is in the version
 * line the update walk uses. The walk of the update reads a version with
 * exactly two numbers (14.23, 2.588) one number wide, so its line is the
 * first number and PostgreSQL goes on from 14.23 to 14.24 and 14.25; every
 * other version keeps the normal line width. Only the update walk uses this;
 * inVersionLine itself and the near stay as they are.
 */
export function sameWalkLine(version, lineVersion) {
  if (typeof version !== 'string' || typeof lineVersion !== 'string') return false;
  const lineTokens = tokenize(lineVersion);
  if (lineTokens.length === 0) return false;
  const width = lineTokens.length === 2 ? 1 : versionLineWidth(lineVersion);
  const a = versionLineOf(version, width);
  const b = versionLineOf(lineVersion, width);
  if (a === null || b === null) return false;
  return compareVersions(a, b) === 0;
}

// A stored text field trimmed, or null when it names nothing (the library's
// _text).
function storedText(value) {
  if (typeof value !== 'string') return null;
  const text = value.trim();
  return text === '' ? null : text;
}

/**
 * fixedInLine(version, row) is true when this row names a repaired version (an
 * exclusive end) in the line of version's first number, and version is at it
 * or above it. Firefox ESR 140.12.0 against a CVE "before 140.12.0 and from
 * 141 before 152.0": the ESR line has its repair, whatever the other lines
 * say. Used for the near relatives (`see`) of a joined product only.
 */
export function fixedInLine(version, row) {
  if (!row || typeof row !== 'object' || typeof version !== 'string') return false;
  const end = storedText(row.end);
  if (end === null || row.end_incl) return false;
  const a = tokenize(version);
  const b = tokenize(end);
  if (a.length === 0 || b.length === 0 || a[0] !== b[0] || !allDigits(a[0])) return false;
  const c = compareVersions(version, end);
  return c === 0 || c === 1;
}

/**
 * answerVersion(text) gives a version text as an answer shows it, not as the
 * row stores it: no backslashes of the CPE writing and no dangling separator
 * it ends in. "12.3.2.4465." becomes "12.3.2.4465"; "15.2\\(6\\)e0a" becomes
 * "15.2(6)e0a". The parentheses of the version notation stay, so a version
 * ending in ")" is not cut. Comparing is not changed by it (a separator is a
 * separator already), so this is only how the answer reads. Anything that is
 * not text is given back as it is.
 */
export function answerVersion(text) {
  if (typeof text !== 'string') return text;
  return text.replace(/\\/g, '').replace(TRAILING_SEPARATORS, '');
}
