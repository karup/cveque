// Pure helpers for the CVE prioritizer page. No DOM, no fetch, no globals.
// Priority and reason always come from the data, worked out in the local
// worker; this file only orders, filters and formats what it received.

import { idName, fromIds } from './env-page/names.js';

// --- CVE IDs in text -------------------------------------------------------
//
// A CVE ID is "CVE-" + a 4 digit year + "-" + 4 to 19 digits. Word and PDFs
// write the dash in many forms, some write a space or an underscore for it,
// and a PDF wraps the id after the dash. The scan reads them all: every dash
// below is read as "-", a soft hyphen or a zero width space inside an id is
// dropped, and a space, an underscore or a line break stands for the dash, so
// "CVE-2021-45046", "CVE 2021 45046", "CVE_2021_45046" and "CVE-2021-" with
// a line break before "45046" are found alike.

// The dashes that read as the plain hyphen: U+2010 to U+2015 (the hyphen to
// the horizontal bar), the minus sign U+2212, the small em dash U+FE58, the
// small hyphen U+FE63 and the fullwidth hyphen U+FF0D. They are written as
// escapes here, never as the marks themselves.
const DASH_RE = /[\u2010-\u2015\u2212\ufe58\ufe63\uff0d]/g;
// The soft hyphen U+00AD and the zero width space U+200B are dropped, not
// read as a dash.
const DROP_RE = /[\u00ad\u200b]/g;
// The fullwidth digits U+FF10 to U+FF19 read as the plain ones.
const WIDE_DIGIT_RE = /[\uff10-\uff19]/g;

// The characters that stand for a dash inside an id, once the dashes above
// are read as "-": the hyphen, the underscore, the space, the tab and the
// line breaks a PDF puts after a dash.
// A colon too: "CVE:2021-44228" and "CVE: 2021-44228".
const ID_SEPS = '-_: \t\r\n';
// At most this many of them stand between two parts of an id. The bound keeps
// a match at most 3 + 3 + 4 + 3 + 19 = 32 characters long, inside the overlap
// of the scanner below, and keeps the scan linear on long runs of dashes or
// of "CVE-": no unbounded quantifier, so no slow regular expression.
const MAX_SEPS = 3;

// Order groups appear in the UI. Anything else sorts after them.
export const PRIORITY_ORDER = ['P1+', 'P1', 'P2', 'P3', 'P4', 'Unscored'];

// The rank of P2, for the order inside it.
const P2_RANK = PRIORITY_ORDER.indexOf('P2');

/**
 * The order inside P2: true when the result is a P2 row that CISA's
 * two answers pick out of the severe, not attacked, not likely rows: the
 * attack can be automated (facts.automatable), it gives full control
 * (facts.impact is "total"), and neither answer is worked out (facts.estimated
 * names neither "automatable" nor "impact"). Those come first inside P2, with
 * a label; the priority never changes. Anything missing or odd is false. The
 * library has the same rule; the score table holds it next to rankRows
 * (site/local/scores.js, leadsRow), with the priority of the request's limits.
 * Pure, no DOM.
 */
export function leadsP2(result) {
  if (!result || typeof result !== 'object' || result.priority !== 'P2') return false;
  const facts = result.facts;
  if (!facts || typeof facts !== 'object') return false;
  if (facts.automatable !== true || facts.impact !== 'total') return false;
  const estimated = facts.estimated;
  if (!Array.isArray(estimated)) return false;
  return !estimated.includes('automatable') && !estimated.includes('impact');
}

/**
 * The priority as it stands on the screen: "Not rated yet" for the
 * CVEs the data has not rated, the priority itself for the rest. The inner
 * value stays "Unscored" in the data, the exports (CSV, JSON) and the group
 * filters; only the screen says "Not rated yet". Pure, no DOM.
 */
export function priorityText(priority) {
  return !priority || priority === 'Unscored' ? 'Not rated yet' : priority;
}

// A CVE ID is at most "CVE-" + 4 digit year + "-" + 19 digits = 29 chars.
export const MAX_ID_LENGTH = 29;

// Overlap kept between streamed chunks so an ID on a slice boundary is
// neither lost nor cut short. Must be >= MAX_ID_LENGTH.
export const DEFAULT_OVERLAP = 64;

// One pass of the two replaces above: the text as the scan reads it. A dash
// never spans a chunk boundary (each character is decoded whole), so this
// runs per chunk as well as over a whole text.
function normalizeForScan(text) {
  return String(text ?? '')
    .replace(DASH_RE, '-')
    .replace(DROP_RE, '')
    .replace(WIDE_DIGIT_RE, (d) => String.fromCharCode(d.charCodeAt(0) - 0xfee0));
}

function isDigitCode(code) {
  return code >= 48 && code <= 57;
}

// The letters of any script, for the word a broken id stands in: the scan takes
// the letters of "CVE-2021-44OO28" as part of the word, so the entry names the
// whole word the person typed. Pure.
const LETTER_RE = /\p{L}/u;
function isLetterCode(code) {
  if (code < 128) return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
  return LETTER_RE.test(String.fromCharCode(code));
}

// True when the word "CVE" (any case) starts at position at: a new start is
// always a new candidate, never a tail of the word before it. Pure.
function startsCve(text, at) {
  const a = text[at];
  const b = text[at + 1];
  const c = text[at + 2];
  if (!a || !b || !c) return false;
  return (
    (a === 'C' || a === 'c') && ((b === 'V' || b === 'v') && (c === 'E' || c === 'e'))
  );
}

// A word as the page shows it: the whole word up to 40 characters, then "..."
// for what is left. A word of 40 or fewer stands whole, so the entry names the
// word the person typed and never a cut of it. Pure.
const MAX_WORD_LENGTH = 40;
export function cutWord(word) {
  return word.length > MAX_WORD_LENGTH ? word.slice(0, MAX_WORD_LENGTH) + '...' : word;
}

// The digits from position at on, and where they end.
function readDigits(text, at) {
  let j = at;
  const n = text.length;
  while (j < n && isDigitCode(text.charCodeAt(j))) j++;
  return j;
}

// Up to max separators from position at on: where they end and how many.
function skipSeps(text, at, max) {
  let j = at;
  let count = 0;
  const n = text.length;
  while (j < n && count < max && ID_SEPS.includes(text[j])) {
    j++;
    count++;
  }
  return { at: j, count };
}

// The next start of "CVE" in any case at or after `from`. The lookahead makes
// the engine skip a lone C or c in one native scan, so a long run of them
// costs one pass, and every match found is a real start of the word.
const CVE_START_RE = /C(?=[Vv][Ee])|c(?=[Vv][Ee])/g;

/**
 * Parse one CVE ID at position at, where "CVE" stands in any case. Gives
 * {id, end} or null. The separators stand for the dash: at most MAX_SEPS of
 * them between "CVE" and the year (none at all in "CVE2021-44228"), and one to
 * MAX_SEPS between the year and the serial. The year is exactly 4 digits, the serial 4 to 19, and the scan
 * stops at the end of the serial, so a longer digit run fails the length and
 * the id is not taken.
 */
function parseCveAt(text, at) {
  const afterCve = skipSeps(text, at + 3, MAX_SEPS);
  const yearEnd = readDigits(text, afterCve.at);
  if (yearEnd - afterCve.at !== 4) return null;
  const afterYear = skipSeps(text, yearEnd, MAX_SEPS);
  if (afterYear.count < 1) return null;
  const serialEnd = readDigits(text, afterYear.at);
  const serial = serialEnd - afterYear.at;
  if (serial < 4 || serial > 19) return null;
  const id =
    'CVE-' +
    text.slice(afterCve.at, yearEnd) +
    '-' +
    text.slice(afterYear.at, serialEnd);
  return { id, end: serialEnd };
}

/**
 * One pass over the normalized text. Every "CVE" is parsed: a valid id is
 * taken and the scan goes on after it; a dash or a slash at once after the
 * id and digits after that are the rest of a range ("CVE-2021-44228/45046"
 * gives the first id and lists the rest as not recognised); everything else
 * that starts with "CVE" and has a digit within MAX_SEPS separators after it
 * is a broken candidate: the whole word it stands in, letters and all, up to
 * 40 characters and then "...", trimmed of the stops and spaces of a sentence
 * ("CVE-1999-0001." is one id and is not listed, "CVE-21-1234." is a broken
 * one, and "CVE-2021-44OO28" is one entry, never a cut of itself). A plain
 * word is neither: "CVEs" and "CVE list" have no digit after them.
 */
function scanText(text) {
  const ids = [];
  const malformed = [];
  let lastIdEnd = -1;
  let lastMalformedEnd = -1;
  const n = text.length;
  let i = 0;
  for (;;) {
    // the next start of the word, in any case; the regex finds it in one
    // native scan, so no slow step on long runs of letters or dashes
    CVE_START_RE.lastIndex = i;
    const found = CVE_START_RE.exec(text);
    if (!found) break;
    const at = found.index;
    const parsed = parseCveAt(text, at);
    if (parsed) {
      ids.push(parsed.id);
      lastIdEnd = parsed.end;
      i = parsed.end;
      // the rest of a range: a dash or a slash at once after the id, then
      // digits: no part of an id, listed as not recognised
      const next = text[parsed.end];
      if (next === '-' || next === '/') {
        const restEnd = readDigits(text, parsed.end + 1);
        if (restEnd > parsed.end + 1) {
          malformed.push(cutWord(text.slice(parsed.end + 1, restEnd)));
          lastMalformedEnd = restEnd;
          i = restEnd;
        }
      }
      continue;
    }
    // no id here: a digit after the word, with or without up to MAX_SEPS
    // separators, makes a broken candidate; a plain word (no digit near, like
    // "CVEs" or "CVE list") is left alone
    const seps = skipSeps(text, at + 3, MAX_SEPS);
    if (!isDigitCode(text.charCodeAt(seps.at))) {
      i = at + 1;
      continue;
    }
    // the candidate runs to the end of its word: the whole word the person
    // typed, letters and all, so "CVE-2021-44OO28" is one entry and never a
    // cut of itself; a letter across a space is the next word ("CVE-21-1234
    // and" names the digits, not "and"), and a new "CVE" always starts a new
    // candidate; the stops and spaces of a sentence are trimmed off below
    let j = seps.at;
    let afterSpace = false;
    while (j < n) {
      const ch = text[j];
      const code = ch.charCodeAt(0);
      if (isDigitCode(code) || ch === '.' || ch === '/' || ch === '-' || ch === '_' || ch === ':') {
        j++;
        afterSpace = false;
      } else if (isLetterCode(code)) {
        if (afterSpace || startsCve(text, j)) break;
        j++;
        afterSpace = false;
      } else if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
        afterSpace = true;
        j++;
      } else break;
    }
    let end = j;
    while (
      end > seps.at &&
      (text[end - 1] === '.' ||
        text[end - 1] === ':' ||
        text[end - 1] === ' ' ||
        text[end - 1] === '\t' ||
        text[end - 1] === '\r' ||
        text[end - 1] === '\n')
    ) {
      end--;
    }
    malformed.push(cutWord(text.slice(at, end).toUpperCase()));
    // the hold-back looks at the untrimmed end of the run: a candidate whose
    // run reached the chunk end may be completed by the next chunk, and then
    // it is not broken at all ("CVE 2021 " at the end is "CVE 2021 44228")
    lastMalformedEnd = j;
    i = end;
  }
  return { ids, malformed, lastIdEnd, lastMalformedEnd };
}

/**
 * Find every CVE ID in text: uppercase, unique, first-seen order.
 * Works on typed lists, CSV and scanner XML alike, and on the dashes Word
 * and PDFs write, the spaces and underscores and the line breaks of a PDF
 * wrap: see the comment at the top of this section.
 */
export function extractCves(text) {
  const out = [];
  const seen = new Set();
  for (const id of scanText(normalizeForScan(text)).ids) {
    if (!seen.has(id)) {
      seen.add(id);
      out.push(id);
    }
  }
  return out;
}

/**
 * The part of a field's text after the last separator (a comma, a semicolon
 * or a line end): what the list offers while a list of products is typed, so
 * "nginx, postgr" offers for "postgr". The whole text when there is no
 * separator. Pure, no DOM.
 */
export function lastProductPart(text) {
  const s = String(text ?? '');
  const at = Math.max(s.lastIndexOf(','), s.lastIndexOf(';'), s.lastIndexOf('\n'), s.lastIndexOf('\r'));
  return at === -1 ? s : s.slice(at + 1);
}

// A version word carries a separator (1.25.3, 6.12.100) or two or more digits
// (16). A lone digit is no version here: "log4j 2" is a product name, not a
// product and a version.
function looksLikeVersion(word) {
  if (!/^v?\d/i.test(word)) return false;
  return /[._+\-~]/.test(word) || (word.match(/\d/g) || []).length >= 2;
}

/**
 * The version at the end of a field's text: "linux kernel 6.12.100"
 * is no product name, but its last word is a version. Gives {word, rest} when
 * the last word reads as a version (it begins with a digit, or with a v and a
 * digit, and carries a separator or two or more digits) and something stands
 * before it; null for anything else, so the whole text always comes first.
 * Pure, no DOM.
 */
export function versionWord(text) {
  const s = String(text ?? '').trim();
  const at = s.lastIndexOf(' ');
  if (at < 0) return null;
  const word = s.slice(at + 1);
  const rest = s.slice(0, at).trim();
  if (!word || !rest || !looksLikeVersion(word)) return null;
  return { word, rest };
}

/**
 * The lone digit at the end of a field's text: "log4j 2" ends in a
 * digit that is no version (versionWord wants a separator or two or more
 * digits) and no product name of its own. Gives {word, rest} when the last
 * word is one digit and something stands before it; null for anything else,
 * so "Windows 11" and "Office 2019" (two or more digits at the end, which
 * versionWord takes) and every other text never reach the search that uses
 * it. Pure, no DOM.
 */
export function loneDigitTail(text) {
  const s = String(text ?? '').trim();
  const at = s.lastIndexOf(' ');
  if (at < 0) return null;
  const word = s.slice(at + 1);
  const rest = s.slice(0, at).trim();
  if (!word || !rest || !/^\d$/.test(word)) return null;
  return { word, rest };
}

// The edition words that stand behind a product name and a version, and the
// names of the Debian and Ubuntu releases that stand behind their numbers.
// The closed list lives in this one place: a word outside it never falls
// away, so "gitlab enterprise" and "red hat enterprise linux" are untouched.
const EDITION_WORDS = new Set(
  ('lts esm pro professional plus home education enterprise standard datacenter ' +
    'express essentials x64 x86 64-bit 32-bit (64-bit) ' +
    'buster bullseye bookworm trixie bionic focal jammy noble').split(' ')
);

/**
 * The text without the edition words at its end: "ubuntu 22.04 lts" is
 * "ubuntu 22.04" and "windows 11 pro" is "windows 11". One or more words of
 * the closed list above fall away from the end, but only when the word that
 * then stands last holds a digit ("22.04", "11", "2022"); "gitlab enterprise"
 * (the word that then stands last holds no digit) and "red hat enterprise
 * linux" (the word does not stand at the end) are untouched. Gives {rest}
 * when something falls away, null for anything else, so the whole text
 * always comes first. Pure, no DOM.
 */
export function editionCut(text) {
  const words = String(text ?? '').trim().split(/\s+/).filter(Boolean);
  let end = words.length;
  while (end > 1 && EDITION_WORDS.has(words[end - 1].toLowerCase())) end -= 1;
  if (end === words.length) return null;
  if (!/\d/.test(words[end - 1])) return null;
  return { rest: words.slice(0, end).join(' ') };
}

// The filler words people type behind a product name ("nginx server",
// "android os", "sonarqube community build", "apache httpd", "nextcloud hub",
// "putty release"), the edition words included ("office professional plus"),
// and the names of the macOS releases behind their numbers ("macos ventura").
// The closed list lives in this one place: a word outside it never falls away.
const FILLER_WORDS = new Set(
  [...EDITION_WORDS].concat(('core software server router routers device devices appliance appliances ' +
    'switch switches camera cameras printer printers firewall series os ' +
    'application app plugin classic framework community edition build ' +
    'version ver release httpd client hub ' +
    'catalina monterey ventura sonoma sequoia tahoe').split(' '))
);

// The two devices whose number is their model: "iPhone 13" is the phone 13, not
// iOS 13. "ios" and "ipados" are not of them.
const MODEL_DEVICES = new Set(['iphone', 'ipad']);

/**
 * Does the text end in one of the two devices above and a whole number: "iPhone
 * 13", "Apple iPad 9"? Then the number is the model and the page asks for the
 * version. "iPhone 17.4" is a version. Pure, no DOM.
 */
export function modelDevice(text) {
  const words = String(text ?? '').trim().toLowerCase().split(/\s+/);
  return words.length > 1 && /^\d+$/.test(words[words.length - 1]) && MODEL_DEVICES.has(words[words.length - 2]);
}

/**
 * The text without the filler words at its end: "nginx server" is "nginx",
 * "sonarqube community build" is "sonarqube" and "d-link dir-820 router" is
 * "d-link dir-820". One or more words of the closed list above fall away from
 * the end, but at least one word stays, so "server" alone is no cut and the
 * whole text always comes first (options.js, fillerOptions). Case does not
 * matter. Gives {rest} when something falls away, null for anything else.
 * Pure, no DOM.
 */
export function fillerCut(text) {
  const words = String(text ?? '').trim().split(/\s+/).filter(Boolean);
  let end = words.length;
  while (end > 1 && FILLER_WORDS.has(words[end - 1].toLowerCase())) end -= 1;
  if (end === words.length) return null;
  return { rest: words.slice(0, end).join(' ') };
}

// The brackets with what is in them fall away, nested ones too: "((Ubuntu))"
// leaves nothing. An unmatched "(" stands. Pure.
function dropBrackets(text) {
  let s = text;
  for (;;) {
    const open = s.lastIndexOf('(');
    if (open === -1) return s;
    const close = s.indexOf(')', open);
    if (close === -1) return s;
    s = s.slice(0, open) + s.slice(close + 1);
  }
}

/**
 * The text as a person would have typed it, for the marks a command, a banner
 * or a label leaves: the brackets with what is in them fall away, nested ones
 * too ("Mozilla Firefox (x64 en-US) 115.0" is "Mozilla Firefox 115.0"); a "/"
 * or ":" directly before a digit, or before a "v" and a digit, becomes a space
 * ("nginx/1.18.0", "postgres:15.3"), and behind a ":" the text is an image tag,
 * whose ending of "-" and letters falls away ("nginx:1.25-alpine" is
 * "nginx 1.25"); a word of three or more letters with a number glued behind it
 * is taken apart when it is the last word ("php7.4" is "php 7.4", "python3" is
 * "python 3", "struts2" is "struts 2"); a "-" or "_" between two letters, or
 * between a letter and a version with a dot, becomes a space ("openssh-server"
 * is "openssh server", "mariadb-server-10.6" is "mariadb server 10.6"; the
 * number of "TS-453" is a model and stays), but never inside a version word ("1.0-rc1" and "2.4.52-1ubuntu4" stand); and everything
 * behind the first version word falls away ("OpenSSH 8.9p1 Ubuntu 3ubuntu0.6"
 * is "OpenSSH 8.9p1", "Exchange 2016 CU23" is "Exchange 2016"), but an update
 * "U" with its number stays glued to it ("VMware ESXi 7.0 U3" is
 * "VMware ESXi 7.0u3"). "Version word" is what versionWord calls one; the
 * first word of the text is never one. The result goes through withVersion and
 * the small words like any typed text (options.js, fieldAnswers). Gives the
 * cleaned text, or null when nothing changes, so the whole text always comes
 * first. Pure, no DOM.
 */
export function cleanedName(text) {
  const given = String(text ?? '').trim();
  // no name is that long, and the patterns below are for names
  if (!given || given.length > 200) return null;
  let s = dropBrackets(given);
  // a "/" or ":" directly before a digit, or before a "v" and a digit,
  // becomes a space; behind a ":" the text is an image tag
  const tagged = /:(?=[vV]?\d)/.test(s);
  s = s.replace(/[:/](?=[vV]?\d)/g, ' ');
  if (tagged) s = s.replace(/(?:-[A-Za-z]+)+$/, '');
  let words = s.split(/\s+/).filter(Boolean);
  // a word of three or more letters with a number glued behind it is taken
  // apart when it is the last word
  if (words.length) {
    const glued = /^([A-Za-z]{3,})(\d[\d.]*)$/.exec(words[words.length - 1]);
    if (glued) words[words.length - 1] = glued[1] + ' ' + glued[2];
  }
  // a "-" or "_" between two letters, or before a version with a dot,
  // becomes a space, but never inside a version word
  words = words.map((word) =>
    looksLikeVersion(word) ? word : word.replace(/([A-Za-z])[-_](?=[A-Za-z]|\d+\.\d)/g, '$1 ')
  );
  // everything behind the first version word falls away, but an update "U"
  // with its number stays glued to it; the first word is never a version word
  for (let i = 1; i < words.length; i++) {
    if (!looksLikeVersion(words[i])) continue;
    const kept = words.slice(0, i + 1);
    const update = words[i + 1];
    if (update && /^u\d+$/i.test(update)) kept[kept.length - 1] += update.toLowerCase();
    words = kept;
    break;
  }
  s = words.join(' ');
  return s === given ? null : s;
}

// The limits of a list of products: 2 to 20 parts, each at most 64
// characters. Outside them the text is one word, not a list.
const MIN_PARTS = 2;
const MAX_PARTS = 20;
const MAX_PART_LENGTH = 64;

/**
 * Split the text of a field into products: commas, semicolons and
 * line ends separate, also when pasted; each part is trimmed and the empty
 * ones fall away. Gives the parts, or null when the text is no list: one
 * part, more than MAX_PARTS, or a part longer than MAX_PART_LENGTH. A text
 * with CVE IDs is never split here; the caller checks that first with
 * extractCves.
 */
export function splitProducts(text) {
  const parts = String(text ?? '')
    .split(/[,;\n\r]+/)
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length < MIN_PARTS || parts.length > MAX_PARTS) return null;
  for (const p of parts) if (p.length > MAX_PART_LENGTH) return null;
  return parts;
}

/**
 * Incremental extraction for big files read in slices. Each push() takes the
 * next chunk of decoded text. A match that ends exactly at the end of a
 * non-final chunk may be cut short by the slice boundary, so it is held back;
 * the overlap re-finds it whole on the next push (or on the final one).
 *
 *   const scan = createCveScanner();
 *   scan.push(textOfSlice1);
 *   scan.push(textOfSlice2);
 *   scan.push('', { final: true });   // flush
 *   scan.result();
 */
export function createCveScanner(overlap = DEFAULT_OVERLAP) {
  if (!(overlap >= MAX_ID_LENGTH)) {
    throw new RangeError('overlap must be at least ' + MAX_ID_LENGTH);
  }
  const out = [];
  const seen = new Set();
  let carry = '';
  return {
    push(text, { final = false } = {}) {
      const combined = carry + normalizeForScan(text);
      const scan = scanText(combined);
      let ids = scan.ids;
      if (!final && ids.length > 0 && scan.lastIdEnd === combined.length) {
        // a match that ends exactly at the chunk end may be cut short by the
        // slice boundary: hold it back, the overlap re-finds it whole
        ids = ids.slice(0, -1);
      }
      for (const id of ids) {
        if (!seen.has(id)) {
          seen.add(id);
          out.push(id);
        }
      }
      carry = combined.slice(-overlap);
    },
    result() {
      return out.slice();
    },
  };
}

/**
 * Sort rows for the table. Stable; missing values always last, whatever the
 * direction. column is one of 'priority', 'cve', 'vendor', 'cvss', 'epss',
 * 'due' or null/undefined for the default order: P1+, P1, P2, P3, P4,
 * Unscored, then inside P2 the leading ones first, then EPSS
 * descending. direction is 'asc' or 'desc'.
 */
export function sortResults(rows, column, direction = 'asc') {
  const cmp = makeComparator(column, direction === 'desc' ? 'desc' : 'asc');
  return rows
    .map((row, index) => ({ row, index }))
    .sort((a, b) => cmp(a.row, b.row) || a.index - b.index)
    .map((x) => x.row);
}

function makeComparator(column, direction) {
  const sign = direction === 'desc' ? -1 : 1;
  // The default order, and the tie-break for every column: priority, then
  // inside P2 the leading ones first, then EPSS descending, then
  // CVSS descending, then CVE ID newest first.
  // Reversing the priority header reverses only the priority.
  if (!column || column === 'default' || column === 'priority') {
    return (a, b) => sign * (rank(a) - rank(b)) || defaultChain(a, b);
  }
  switch (column) {
    case 'cve':
      return (a, b) => cveCompare(a.cve, b.cve, sign) || defaultChain(a, b);
    case 'vendor':
      return (a, b) => vendorCompare(a, b, sign) || defaultChain(a, b);
    case 'cvss':
      return (a, b) => numericCompare(cvssOf, sign)(a, b) || defaultChain(a, b);
    case 'epss':
      return (a, b) => numericCompare(epssOf2, sign)(a, b) || defaultChain(a, b);
    case 'due':
      return (a, b) =>
        dateCompare(
          a.kev ? a.kev.due : null,
          b.kev ? b.kev.due : null,
          sign
        ) || defaultChain(a, b);
    default:
      return (a, b) => defaultChain(a, b);
  }
}

function cvssOf(row) {
  return row.cvss ? row.cvss.score : null;
}

function epssOf2(row) {
  return row.epss ? row.epss.score : null;
}

// Ties break in the default order: priority, then inside P2 the leading ones
// first, then EPSS descending (missing last), CVSS descending
// (missing last), CVE ID newest first.
function defaultChain(a, b) {
  const r = rank(a) - rank(b);
  if (r) return r;
  // Inside P2 the leading ones come first; the rest keep the order
  // as it was. Only the P2 group has a lead, so the check stands between the
  // priority and the EPSS.
  if (rank(a) === P2_RANK) {
    const lead = (leadsP2(b) ? 1 : 0) - (leadsP2(a) ? 1 : 0);
    if (lead) return lead;
  }
  const e = descendingMissing(epssOf2(a), epssOf2(b));
  if (e) return e;
  const c = descendingMissing(cvssOf(a), cvssOf(b));
  if (c) return c;
  return cveNewest(a.cve, b.cve);
}

function descendingMissing(x, y) {
  if (x == null || y == null) return (x == null ? 1 : 0) - (y == null ? 1 : 0);
  if (x === y) return 0;
  return x > y ? -1 : 1;
}

// CVE ID newest first: the fixed newest-first case of cveCompare.
function cveNewest(a, b) {
  return -cveCompare(a, b);
}

function rank(row) {
  const i = PRIORITY_ORDER.indexOf(row.priority);
  return i === -1 ? PRIORITY_ORDER.length : i;
}

// CVE IDs sort by year, then by number. The number can exceed 2^53, so BigInt.
// Unparseable IDs sort last whatever the direction.
function cveCompare(a, b, sign = 1) {
  const pa = parseCve(a);
  const pb = parseCve(b);
  if (!pa || !pb) return (pb ? 1 : 0) - (pa ? 1 : 0);
  if (pa.year !== pb.year) return sign * (pa.year - pb.year);
  if (pa.num < pb.num) return -sign;
  if (pa.num > pb.num) return sign;
  return 0;
}

function parseCve(id) {
  const m = /^CVE-(\d{4})-(\d+)$/.exec(String(id ?? ''));
  if (!m) return null;
  return { year: Number(m[1]), num: BigInt(m[2]) };
}

// Rows without vendor and product sort last whatever the direction.
function vendorCompare(a, b, sign = 1) {
  const ka = a.vendor || a.product ? [a.vendor ?? '', a.product ?? ''] : null;
  const kb = b.vendor || b.product ? [b.vendor ?? '', b.product ?? ''] : null;
  if (!ka || !kb) return (kb ? 1 : 0) - (ka ? 1 : 0);
  if (ka[0] !== kb[0]) return sign * (ka[0] < kb[0] ? -1 : 1);
  if (ka[1] !== kb[1]) return sign * (ka[1] < kb[1] ? -1 : 1);
  return 0;
}

function numericCompare(get, sign) {
  return (a, b) => {
    const x = get(a);
    const y = get(b);
    if (x == null || y == null) return (x == null ? 1 : 0) - (y == null ? 1 : 0);
    return sign * Math.sign(x - y);
  };
}

function dateCompare(a, b, sign) {
  const ta = a == null ? NaN : Date.parse(a);
  const tb = b == null ? NaN : Date.parse(b);
  const aBad = Number.isNaN(ta);
  const bBad = Number.isNaN(tb);
  if (aBad || bBad) return (aBad ? 1 : 0) - (bBad ? 1 : 0);
  return sign * Math.sign(ta - tb);
}

/**
 * Filter rows for the table. priorities is an array (or Set) of group names;
 * empty, null or undefined means no group filter. text is matched case
 * insensitively against CVE ID, vendor, product and priority, so the search
 * text "unscored" still finds the CVEs the data has not rated; "_"
 * counts as a space on both sides so "log4j2" and "log_4j2" behave the same.
 * extraOf, when given, adds the words of one row that only the view knows,
 * the packages and the repos of a repo check; the view works them out once
 * per answer and never per key press.
 */
export function filterResults(rows, { priorities, text, extraOf } = {}) {
  const active =
    priorities instanceof Set
      ? priorities.size > 0
        ? priorities
        : null
      : Array.isArray(priorities) && priorities.length > 0
        ? new Set(priorities)
        : null;
  const q = normalize(text);
  return rows.filter((row) => {
    if (active && !active.has(row.priority)) return false;
    if (q) {
      const hay = normalize(
        [row.cve, row.vendor ?? '', row.product ?? '', row.priority ?? '', extraOf ? extraOf(row) : ''].join(' ')
      );
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

function normalize(value) {
  return String(value ?? '')
    .toLowerCase()
    .replaceAll('_', ' ')
    .trim();
}

function fixUnderscores(value) {
  return value == null ? '' : String(value).replaceAll('_', ' ');
}

export function sentenceCase(value) {
  if (!value) return '';
  const lower = String(value).toLowerCase();
  return lower.charAt(0).toUpperCase() + lower.slice(1);
}

// The first letter of a sentence capitalised, the rest as typed, so a row or
// a reason reads as a sentence wherever it opens one. sentenceCase lower-cases
// the rest, for the words the data carries.
export function capFirst(text) {
  const s = String(text ?? '');
  return s ? s.charAt(0).toUpperCase() + s.slice(1) : s;
}

/**
 * What the vendor column shows: vendor and product from their own fields,
 * vendor in plain ink and product greyed. A row whose name is only the two
 * halves of a product id says the one name the search writes for it,
 * never the raw id twice ("linux linux kernel"). With neither, say why:
 * the status in sentence case, "Not found in NVD" when the lookup says not
 * found, else "Vendor not listed".
 */
export function vendorCell(row) {
  if (fromIds(row.vendor, row.product)) {
    return [{ text: idName(row.vendor, row.product), sub: false }];
  }
  const vendor = fixUnderscores(row.vendor);
  const product = fixUnderscores(row.product);
  if (vendor || product) {
    const parts = [];
    if (vendor) parts.push({ text: vendor, sub: false });
    if (product) parts.push({ text: product, sub: true });
    return parts;
  }
  if (row.status === 'not found') return [{ text: 'Not found in NVD', sub: true }];
  if (row.status && row.status !== 'ok') return [{ text: sentenceCase(row.status), sub: true }];
  return [{ text: 'Vendor not listed', sub: true }];
}

const CSV_HEADER = [
  'Priority',
  'CVE',
  'Vendor',
  'Product',
  'CVSS score',
  'CVSS severity',
  'CVSS version',
  'EPSS',
  'EPSS percentile',
  'KEV added',
  'KEV due',
  'Ransomware use',
  'Status',
  'Reason',
];

/**
 * Rows to CSV text, RFC 4180: CRLF records, fields with a comma, quote, CR or
 * LF are quoted and quotes doubled. A text cell starting with = + - @ tab or
 * CR gets a leading apostrophe so spreadsheets do not run it as a formula;
 * numbers are left alone. Includes a header row. extra, when given, holds
 * { header, cellsOf }: columns the view adds in one mode (the packages of a
 * repo check), with one function of the row for their cells; every cell of
 * them goes through the same guard.
 */
export function toCsv(rows, extra = null) {
  const head = extra && Array.isArray(extra.header) ? CSV_HEADER.concat(extra.header) : CSV_HEADER;
  const lines = [head.map(csvCell).join(',')];
  for (const row of rows) {
    lines.push(
      [
        row.priority ?? '',
        row.cve ?? '',
        row.vendor ?? '',
        row.product ?? '',
        row.cvss ? row.cvss.score : '',
        row.cvss ? row.cvss.severity ?? '' : '',
        row.cvss ? row.cvss.version ?? '' : '',
        row.epss ? row.epss.score : '',
        row.epss ? row.epss.percentile ?? '' : '',
        row.kev ? row.kev.added ?? '' : '',
        row.kev ? row.kev.due ?? '' : '',
        row.kev && row.kev.ransomware !== null ? (row.kev.ransomware ? 'yes' : 'no') : '',
        row.status ?? '',
        row.reason ?? '',
        ...(extra && typeof extra.cellsOf === 'function' ? extra.cellsOf(row) : []),
      ]
        .map(csvCell)
        .join(',')
    );
  }
  return lines.join('\r\n') + '\r\n';
}

const INJECT_RE = /^[=+\-@\t\r]/;

// The guard against a spreadsheet running a cell as a formula: an apostrophe
// before = + - @ tab or CR. Numbers are left alone, as toCsv has always done.
export function guardCell(value) {
  if (value == null || value === '') return '';
  const text = String(value);
  return typeof value === 'number' || !INJECT_RE.test(text) ? text : "'" + text;
}

// One cell as RFC 4180 asks: the guard, and quotes around a cell with a
// comma, a quote, CR or LF, with the quotes doubled.
export function csvCell(value) {
  const text = guardCell(value);
  if (/[",\r\n]/.test(text)) {
    return '"' + text.replaceAll('"', '""') + '"';
  }
  return text;
}

/**
 * Thousands separators, for counts on screen: 25001 becomes "25,001".
 */
export function fmtInt(n) {
  return new Intl.NumberFormat('en').format(n);
}

/**
 * A message from elsewhere, ready to end our own full stop: trailing stops and
 * spaces come off, so "bad." plus "." cannot become "bad..".
 */
export function finishSentence(text) {
  return String(text ?? '').replace(/[.\s]+$/, '');
}

/**
 * The direction a column sorts by on its first click: scores highest first,
 * due dates earliest first, everything else ascending. The next click reverses.
 */
export function firstDirection(column) {
  if (column === 'cvss' || column === 'epss') return 'desc';
  return 'asc';
}

/**
 * A list that may run to thousands of items: the first max entries, plus how
 * many were left out. The count stays exact.
 */
export function listWithMore(items, max = 10) {
  const shown = items.slice(0, max);
  return { shown, more: items.length - shown.length };
}

// Something that looks like a CVE ID but is broken: a short year, a short
// serial, too many digits, the rest of a range. Ordinary words that merely
// contain "CVE" ("CVEs", "CVE list") are not reported: the scan above tells
// them from a broken id by the digits that stand after the word.

/**
 * The broken-looking CVE ids in one chunk of text, uppercase, with the stops
 * and spaces of a sentence trimmed off. For a chunk that is not the last, a
 * candidate ending exactly at the chunk end may be cut by the slice boundary
 * and is held back; the caller re-finds it whole next time.
 */
export function malformedCandidates(text, { final = true } = {}) {
  const normalized = normalizeForScan(text);
  const scan = scanText(normalized);
  let candidates = scan.malformed;
  if (!final && candidates.length > 0 && scan.lastMalformedEnd === normalized.length) {
    candidates = candidates.slice(0, -1);
  }
  return candidates;
}

/**
 * The malformed candidates of one file chunk, plus the carry for the next
 * one: an id broken by a slice boundary is completed by the tail of what this
 * chunk saw, so it is still reported whole. Pass the previous carry back in.
 */
export function malformedInChunk(carry, chunkText, options = {}) {
  const combined = normalizeForScan(carry) + normalizeForScan(chunkText);
  return {
    candidates: malformedCandidates(combined, options),
    carry: combined.slice(-DEFAULT_OVERLAP),
  };
}

/**
 * Position on the EPSS axis: 0 at the top (EPSS 1) and 1 at the bottom
 * (EPSS 0). The cube root gives the skewed low scores room between the 0.1%
 * and 1% gridlines.
 */
export function epssPosition(score) {
  return 1 - Math.cbrt(score);
}

/** The way back from the axis: the EPSS score at a position, 0 to 1. */
export function epssFromPosition(position) {
  return Math.pow(1 - position, 3);
}

/**
 * The broken-looking CVE ids in text, uppercase, unique, first-seen order.
 */
export function findMalformed(text) {
  const out = [];
  const seen = new Set();
  for (const candidate of malformedCandidates(text, { final: true })) {
    if (!seen.has(candidate)) {
      seen.add(candidate);
      out.push(candidate);
    }
  }
  return out;
}

// The file names that are package lists, not CVE lists: they name the
// packages of a build, not its flaws. The page cannot read them yet.
const PACKAGE_FILE_NAMES = [
  'package-lock.json',
  'yarn.lock',
  'poetry.lock',
  'requirements.txt',
  'go.sum',
  'cargo.lock',
  'pom.xml',
];

// The file name endings of a CycloneDX or SPDX bill of materials.
const PACKAGE_FILE_ENDINGS = ['.cdx.json', '.cdx.xml', '.spdx.json', '.spdx'];

// The answer of the page for a package list: it cannot read package lists
// yet, and a scanner's CVE list is what shows which of the packages are
// yours. One sentence, read by the environment view and the list.
export const PACKAGE_LIST_NOTE =
  'CVEQue cannot read package lists yet. A CVE list from your scanner works.';

/**
 * Is this a package list (a CycloneDX or SPDX bill of materials, a lock file
 * or a requirements file) rather than a list of CVEs? The name says it for
 * the known ones; the text says it for the marks of the two formats, read
 * from the head of the file, so a long file costs little. A file with CVE
 * ids in it is never a package list here: the callers ask only of files the
 * scan found no ids in.
 */
export function looksLikePackageList(name, text) {
  const lower = String(name ?? '').toLowerCase();
  if (PACKAGE_FILE_NAMES.includes(lower)) return true;
  if (PACKAGE_FILE_ENDINGS.some((ending) => lower.endsWith(ending))) return true;
  const head = String(text ?? '').slice(0, 8192);
  if (!head) return false;
  return (
    // the JSON mark of CycloneDX, and the XML namespace of its schema
    head.includes('CycloneDX') ||
    head.includes('cyclonedx.org/schema/bom') ||
    // the three shapes of SPDX: JSON, tag-value and the head of the tag
    head.includes('"spdxVersion"') ||
    head.includes('SPDXVersion:') ||
    head.includes('SPDXID:') ||
    /^SPDX-2\./.test(head)
  );
}

/**
 * Pick a byte order mark from the first bytes of a file. PowerShell saves
 * text as UTF-16 often enough to matter. Returns the encoding and how many
 * leading bytes to skip (the mark itself).
 */
export function detectEncoding(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes ?? []);
  if (b.length >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) {
    return { encoding: 'utf-8', offset: 3 };
  }
  if (b.length >= 2 && b[0] === 0xff && b[1] === 0xfe) {
    return { encoding: 'utf-16le', offset: 2 };
  }
  if (b.length >= 2 && b[0] === 0xfe && b[1] === 0xff) {
    return { encoding: 'utf-16be', offset: 2 };
  }
  return { encoding: 'utf-8', offset: 0 };
}

/**
 * Among points within maxDist pixels, the most urgent one first: P1+ before
 * the rest, then EPSS descending, then CVSS descending, then newest id.
 * points are {row, dist}; returns the row or null.
 */
export function mostUrgentWithin(points, maxDist) {
  const near = points.filter((p) => p.dist <= maxDist);
  if (near.length === 0) return null;
  near.sort((a, b) => {
    const r = rank(a.row) - rank(b.row);
    if (r) return r;
    const e = descendingMissing(epssScore(a.row), epssScore(b.row));
    if (e) return e;
    const c = descendingMissing(cvssScore(a.row), cvssScore(b.row));
    if (c) return c;
    return cveNewest(a.row.cve, b.row.cve);
  });
  return near[0].row;
}

function epssScore(row) {
  return row.epss ? row.epss.score : null;
}

function cvssScore(row) {
  return row.cvss ? row.cvss.score : null;
}

/**
 * Split ids into chunks of at most max. Above the limit of the call the ids
 * go as several messages and the answers are merged in order.
 */
export function chunk(ids, max) {
  if (!Number.isInteger(max) || max < 1) {
    throw new RangeError('chunk size must be a positive integer');
  }
  const out = [];
  for (let i = 0; i < ids.length; i += max) {
    out.push(ids.slice(i, i + max));
  }
  return out;
}

/**
 * Gate for the re-score requests: each change takes the next sequence number;
 * an answer may only be applied while its number is still the latest. A late
 * old answer is therefore ignored, and the UI aborts the older request itself.
 */
export function createScoreGate() {
  let latest = 0;
  return {
    begin() {
      latest += 1;
      return latest;
    },
    isCurrent(seq) {
      return seq === latest;
    },
  };
}
