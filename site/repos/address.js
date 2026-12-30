// Reading GitHub addresses and package lists from pasted text. This file
// reads the addresses only: pure functions, no DOM, no fetch, no dependency.

// A line is a repo when the WHOLE line is one of these shapes; anything else
// (a CVE id, a mistake, a date) is left for the reader to deal with.
//
//   owner/name, owner/name@ref
//   github.com/owner/name, https://github.com/owner/name, http, www.,
//     a .git end, a trailing /, ?query, #hash
//   git@github.com:owner/name.git
//   .../tree/<ref>, .../commit/<sha>, .../releases/tag/<ref>
//   .../blob/<ref>/path and .../tree/<ref>/path (first segment is the ref)
//   any other page of the repo (/issues/3, /pull/7) is the repo without a ref

const OWNER_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/;
const NAME_RE = /^[A-Za-z0-9._-]+$/;
const DIGITS_RE = /^[0-9]+$/;
// a ref may not hold a space, "..", a control character, or these characters
const REF_BAD_RE = /[\s~^:?*[\]\\`]/;
// The pages of GitHub itself: a single segment that names one of them is a
// page of GitHub, never an account.
const GITHUB_PAGES = new Set([
  'about',
  'features',
  'pricing',
  'login',
  'settings',
  'topics',
  'trending',
  'marketplace',
  'explore',
  'search',
  'sponsors',
  'notifications',
]);

// The whole text, split into lines. \r\n, \n and \r all end a line.
function toLines(text) {
  return text.split(/\r\n|\n|\r/);
}

// owner: letters, digits and -, at most 39, never starting or ending in -
function validOwner(owner) {
  return typeof owner === 'string' && owner.length <= 39 && OWNER_RE.test(owner);
}

// name: letters, digits, ., - and _, at most 100, never "." or ".."
function validName(name) {
  return typeof name === 'string' && name.length <= 100 && name !== '.' && name !== '..' && NAME_RE.test(name);
}

// A date like 12/2024 is digits on both sides and is not a repo. "and/or" is
// letters on both sides and is accepted (the answer will be "not found").
function bothDigits(owner, name) {
  return DIGITS_RE.test(owner) && DIGITS_RE.test(name);
}

// A ref is no ref when it holds a space, "..", a control character, one of
// ~ ^ : ? * [ \`, or is longer than 200. An empty ref is also no ref.
function validRef(ref) {
  if (typeof ref !== 'string' || ref.length === 0 || ref.length > 200) return false;
  if (ref.indexOf('..') !== -1) return false;
  if (REF_BAD_RE.test(ref)) return false;
  for (let i = 0; i < ref.length; i++) {
    const c = ref.charCodeAt(i);
    if (c < 32 || c === 127) return false;
  }
  return true;
}

// the value of one hex character, or -1 when it is not one
function hexVal(ch) {
  if (typeof ch !== 'string' || ch.length !== 1) return -1;
  const c = ch.charCodeAt(0);
  if (c >= 48 && c <= 57) return c - 48; // 0-9
  if (c >= 97 && c <= 102) return c - 87; // a-f
  if (c >= 65 && c <= 70) return c - 55; // A-F
  return -1;
}

// Percent-decode a link segment. A malformed escape gives null, so the line is
// then not a repo. Bytes are read as UTF-8.
function percentDecode(segment) {
  if (segment.indexOf('%') === -1) return segment;
  const bytes = [];
  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i];
    if (ch !== '%') {
      const code = segment.charCodeAt(i);
      if (code > 126) return null; // a raw non-ASCII character, not an escape
      bytes.push(code);
      continue;
    }
    const hi = hexVal(segment[i + 1]);
    const lo = hexVal(segment[i + 2]);
    if (hi === -1 || lo === -1) return null; // a broken escape
    bytes.push(hi * 16 + lo);
    i += 2;
  }
  let allAscii = true;
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] > 127) {
      allAscii = false;
      break;
    }
  }
  if (allAscii) {
    // built one at a time: apply on a huge array could overflow the stack
    const chars = new Array(bytes.length);
    for (let i = 0; i < bytes.length; i++) chars[i] = String.fromCharCode(bytes[i]);
    return chars.join('');
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(bytes));
  } catch {
    return null; // broken UTF-8
  }
}

// The path after the owner and name. tree and blob take the first segment as
// the ref; commit takes the sha; releases/tag takes everything after the tag;
// every other page is the repo without a ref.
function refFromPath(segments) {
  if (segments.length === 0) return { ref: null };
  const kind = segments[0];
  if (kind === 'tree' || kind === 'blob' || kind === 'commit') {
    if (segments.length < 2) return null; // the word alone names no ref
    const ref = percentDecode(segments[1]);
    if (ref === null || !validRef(ref)) return null;
    return { ref };
  }
  if (kind === 'releases') {
    if (segments[1] === 'tag' && segments.length >= 3) {
      const ref = percentDecode(segments.slice(2).join('/'));
      if (ref === null || !validRef(ref)) return null;
      return { ref };
    }
    return { ref: null }; // the releases page, or a tag with nothing after it
  }
  return { ref: null }; // issues, pull, wiki, and every other page
}

// Two CVE ids joined by a slash ("CVE-2021-44228/CVE-2020-1472"), or an id and
// the end of a range, read like owner/name. The bare shape is then the ids,
// never a repo; a full github.com address still names one.
const CVE_OWNER_RE = /^cve-\d{4}-\d{4,}$/i;

// A name and its version, as a server's banner writes them ("nginx/1.18.0",
// "OpenSSH/9.6p1"), read like owner/name too. A name with a dot between its
// digits is the version; a full github.com address still names a repo.
const VERSION_NAME_RE = /^v?\d+\.\d[A-Za-z0-9._-]*$/i;

// owner/name, with an optional @ref. The bare shape has no path.
function parseBare(line) {
  const at = line.indexOf('@');
  let repoPart = line;
  let ref = null;
  if (at !== -1) {
    repoPart = line.slice(0, at);
    ref = line.slice(at + 1);
    if (!validRef(ref)) return null;
  }
  const segments = repoPart.split('/');
  if (segments.length !== 2) return null;
  const owner = segments[0];
  let name = segments[1];
  if (!validOwner(owner) || CVE_OWNER_RE.test(owner)) return null;
  if (/\.git$/i.test(name)) name = name.slice(0, -4);
  if (!validName(name)) return null;
  if (bothDigits(owner, name) || VERSION_NAME_RE.test(name)) return null;
  return { owner, name, ref };
}

// The path after github.com/ or after git@github.com:.
function parseHostPath(pathPart) {
  // a query or a fragment ends the address
  const cut = pathPart.search(/[?#]/);
  if (cut !== -1) pathPart = pathPart.slice(0, cut);
  const segments = pathPart.split('/');
  // a trailing slash adds an empty last segment; it does not count
  while (segments.length > 0 && segments[segments.length - 1] === '') segments.pop();
  if (segments.length < 2) return null;
  // the orgs page (github.com/orgs/php, github.com/orgs/php/repositories)
  // names an account with many repos, not the repo "orgs/php": no repo line
  if (segments[0].toLowerCase() === 'orgs') return null;
  const owner = segments[0];
  if (!validOwner(owner)) return null;
  // the name may carry an @ref, as in github.com/owner/name@v1.2
  let namePart = segments[1];
  let refFromAt = null;
  const at = namePart.indexOf('@');
  if (at !== -1) {
    // everything after the @ is the ref: a branch may hold a "/"
    refFromAt = [namePart.slice(at + 1), ...segments.slice(2)].join('/');
    namePart = namePart.slice(0, at);
  }
  let name = namePart;
  if (/\.git$/i.test(name)) name = name.slice(0, -4);
  if (!validName(name)) return null;
  if (bothDigits(owner, name)) return null;
  const path = refFromAt === null ? refFromPath(segments.slice(2)) : { ref: null };
  if (path === null) return null;
  if (path.ref !== null) return { owner, name, ref: path.ref };
  if (refFromAt !== null) {
    if (!validRef(refFromAt)) return null;
    return { owner, name, ref: refFromAt };
  }
  return { owner, name, ref: null };
}

// One whole line: the repo it names, or null when it is not a repo line.
function parseLine(line) {
  if (line.startsWith('git@github.com:')) {
    return parseHostPath(line.slice('git@github.com:'.length));
  }
  let body = line;
  const lower = line.toLowerCase();
  if (lower.startsWith('https://')) body = line.slice(8);
  else if (lower.startsWith('http://')) body = line.slice(7);
  if (body.toLowerCase().startsWith('www.')) body = body.slice(4);
  if (body.toLowerCase().startsWith('github.com/')) {
    return parseHostPath(body.slice('github.com/'.length));
  }
  // a scheme or a www. that is not github.com is not a repo
  if (body !== line) return null;
  return parseBare(line);
}

// The account a line names, or null: a github.com address that holds no repo
// and names an account with many repos - github.com/php, github.com/php/,
// www., http://, a ?query, a #hash, and the orgs page github.com/orgs/php.
// Only when the owner part passes the owner rule; the pages of GitHub itself
// (about, features, ...) are no accounts; a bare word names no account page.
// Pure.
export function accountOfLine(line) {
  if (typeof line !== 'string') return null;
  let body = line.trim();
  const lower = body.toLowerCase();
  if (lower.startsWith('https://')) body = body.slice(8);
  else if (lower.startsWith('http://')) body = body.slice(7);
  if (body.toLowerCase().startsWith('www.')) body = body.slice(4);
  if (!body.toLowerCase().startsWith('github.com/')) return null;
  let path = body.slice('github.com/'.length);
  // a query or a fragment ends the address
  const cut = path.search(/[?#]/);
  if (cut !== -1) path = path.slice(0, cut);
  const segments = path.split('/');
  while (segments.length > 0 && segments[segments.length - 1] === '') segments.pop();
  if (segments.length === 0) return null;
  if (segments.length === 1) {
    const owner = segments[0];
    if (GITHUB_PAGES.has(owner.toLowerCase())) return null;
    return validOwner(owner) ? owner : null;
  }
  if (segments[0].toLowerCase() === 'orgs' && validOwner(segments[1])) return segments[1];
  return null;
}

// The key of a repo: owner and name in lower case, the ref as it was written.
// The environment holds it beside every repo of a drawing (env/graph.js and
// env/store.js read it from here), so the one definition stays here.
export function repoKey(owner, name, ref) {
  const base = owner.toLowerCase() + '/' + name.toLowerCase();
  return ref === null ? base : base + '@' + ref;
}

// True when owner, name and ref give exactly this repo back through the one
// reader of addresses: only such a repo may stand in a drawing, because a
// saved drawing is read with the same rule.
export function isRepoAddress(owner, name, ref) {
  if (typeof owner !== 'string' || typeof name !== 'string') return false;
  if (ref !== null && typeof ref !== 'string') return false;
  const { repos } = readRepoLines(owner + '/' + name + (ref === null ? '' : '@' + ref));
  const hit = repos.length === 1 ? repos[0] : null;
  return !!hit && hit.owner === owner && hit.name === name && hit.ref === ref;
}

// Read the lines of a pasted text. Every line that is a GitHub address becomes
// a repo; every other line is kept in "rest", unchanged and in order, so CVE
// ids and mistakes still reach the reader. The same key twice gives one entry
// and the first spelling stays. Never throws, and runs in linear time.
export function readRepoLines(text) {
  let source = text;
  if (typeof source !== 'string') source = source == null ? '' : String(source);
  if (source.charCodeAt(0) === 0xfeff) source = source.slice(1); // a leading BOM
  const repos = [];
  const seen = new Map();
  const rest = [];
  try {
    const lines = toLines(source);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i].trim();
      if (line === '') continue; // empty lines do not matter
      const repo = parseLine(line);
      if (repo === null) {
        rest.push(line);
        continue;
      }
      const key = repoKey(repo.owner, repo.name, repo.ref);
      if (seen.has(key)) continue; // the first spelling stays
      seen.set(key, true);
      repos.push({ owner: repo.owner, name: repo.name, ref: repo.ref, key, line });
    }
  } catch {
    // never throws: a broken line is left in the rest
    return { repos, rest: rest.join('\n') };
  }
  return { repos, rest: rest.join('\n') };
}