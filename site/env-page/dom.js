// Small helpers shared by the environment page files. Everything here is
// plain DOM: text only through textContent, no innerHTML, no style attributes
// in markup (the few values that must vary per element go in as CSS custom
// properties through the style object, which the strict CSP allows).

import { PRODUCT_LOGOS } from './icons.js';
import { ownText } from '../version-text.js';
import { leadsP2 } from '../logic.js';

// The one fmtInt of the page (site/logic.js), for the files that already
// import their helpers from here.
export { fmtInt } from '../logic.js';

export const SVG_NS = 'http://www.w3.org/2000/svg';

export function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

export function svgEl(tag, attrs) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs)) node.setAttribute(key, value);
  return node;
}

// A date as people read it: "18 Dec 2026", in UTC like the rest of the page.
export function fmtDate(iso) {
  if (!iso) return '';
  const date = new Date(iso.length === 10 ? iso + 'T00:00:00Z' : iso);
  if (Number.isNaN(date.getTime())) return String(iso);
  return new Intl.DateTimeFormat('en-GB', {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
    timeZone: 'UTC',
  }).format(date);
}

// A short date: "18 Dec", no year; a bare 10-char day is read as UTC midnight.
export function fmtDay(iso) {
  if (!iso) return '';
  const date = new Date(iso.length === 10 ? iso + 'T00:00:00Z' : iso);
  if (Number.isNaN(date.getTime())) return String(iso);
  return new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' }).format(date);
}

export function plural(n, word) {
  return n + ' ' + word + (n === 1 ? '' : 's');
}

// The counts of one system's findings: the priority slots, the unscored and
// the "check by hand" rows, and the total. Pure, so the tiles and the list
// count a system the same way.
export function countsOf(state, id) {
  const out = { p1plus: 0, p1: 0, p2: 0, p3: 0, p4: 0, unscored: 0, unsure: 0, total: 0, handP1plus: 0, handP1: 0 };
  for (const row of state.findings) {
    if (row.system !== id) continue;
    const slot = { 'P1+': 'p1plus', P1: 'p1', P2: 'p2', P3: 'p3', P4: 'p4' }[row.priority];
    if (slot) out[slot] += 1;
    else out.unscored += 1;
    out.total += 1;
  }
  for (const row of state.unsure || []) {
    if (row.system !== id) continue;
    out.unsure += 1;
    if (row.priority === 'P1+') out.handP1plus += 1;
    else if (row.priority === 'P1') out.handP1 += 1;
  }
  return out;
}

// --- the "Public exploit" label -------------------------------------------
//
// One function for every list: the quiet label beside a CVE that a public
// exploit exists for. It is a fact beside the priority, never a rule: it
// changes no priority, no order, no count and no deadline. An attacked CVE
// (P1+) has a stronger word already, so a P1+ row never carries it; a row
// whose exploit is not known (null) carries nothing, and "no exploit" is
// never written. The CVE panel says the fact in its own line instead.

// Whether a row shows the label: the exploit is known (true) and the row is
// not P1+. Pure, so the tests hold it.
export function hasExploitTag(exploit, priority) {
  return exploit === true && priority !== 'P1+';
}

// The label itself: plain text, no icon, no title attribute. null when the
// row shows none, so the caller appends nothing.
export function exploitTag(exploit, priority) {
  if (!hasExploitTag(exploit, priority)) return null;
  return el('span', 'tag-exploit', 'Public exploit');
}

// --- the order inside P2 label ---------------------------------------------
//
// The quiet label of the P2 rows CISA's two answers pick out: the attack can
// be automated and it gives full control, and neither is worked out. Those
// come first inside P2; the label says so beside the id, like the "Public
// exploit" label and with the same quiet look (the class tag-exploit, so the
// wrapping and the colour carry over). It is a fact beside the
// priority, never a rule: the order is the one pure leadsP2 in site/logic.js,
// and the label changes no priority, no count and no deadline.

// Whether a row shows the label: the row leads inside P2. The judged finding
// and the compare point carry the worked-out answer (leads, from leadsP2);
// the row of Your list carries the facts, so the rule is asked of them here.
// A row that carries neither shows nothing. Pure, so the tests hold it.
export function hasLeadsTag(row) {
  if (!row || typeof row !== 'object') return false;
  if (row.leads !== undefined) return row.leads === true;
  return leadsP2(row);
}

// The label itself: plain text, no icon, no title attribute. null when the
// row shows none, so the caller appends nothing. Beside the "Public exploit"
// label the two can stand, and this one stands first ("Public exploit"
// second).
export function leadsTag(row) {
  if (!hasLeadsTag(row)) return null;
  return el('span', 'tag-exploit', 'Easy to automate, full control');
}

// The quiet second sentence of the advised version, as the lists and
// the drawing card show it. ownText (site/version-text.js) is the one place the
// words are worked out; this only puts them on the page. The urgent clause,
// when there is one, stands in the P1 colour: ownText keeps the base free of
// commas, so the clause follows the first ", " and is split off here. Returns
// null when the library gave nothing to say, so the caller appends nothing.
export function ownSentence(v, className) {
  const text = ownText(v);
  if (!text) return null;
  const node = el('span', className);
  const urgent = !!v && typeof v.own_urgent === 'number' && v.own_urgent > 0;
  const comma = urgent ? text.indexOf(', ') : -1;
  if (comma !== -1) {
    node.append(document.createTextNode(text.slice(0, comma + 1)));
    node.append(el('span', 'own-urgent', text.slice(comma + 1)));
  } else {
    node.textContent = text;
  }
  return node;
}

// The priority glyphs, the same shapes as on the list page: a red diamond for
// P1+, coloured circles for the rest, a dashed one for what is unknown. The
// shape carries the meaning, so colour is never the only sign.
export function glyph(kind) {
  const svg = svgEl('svg', { class: 'g', viewBox: '0 0 22 22', 'aria-hidden': 'true' });
  if (kind === 'p1x') {
    svg.append(svgEl('path', { d: 'M11 1 21 11 11 21 1 11Z', fill: 'var(--p1x)' }));
  } else if (kind === 'hand') {
    // the hollow sign: the shape of a dot, no fill, so it is never read as a
    // certainty. The stroke takes the colour of the text,
    // so a pressed counter never hides it: the background of a pressed counter
    // is the ink, and an ink stroke stood ink on ink, invisible.
    svg.append(
      svgEl('circle', {
        cx: 11,
        cy: 11,
        r: 7,
        fill: 'none',
        stroke: 'currentColor',
        'stroke-width': 2.5,
      })
    );
  } else if (kind === 'none') {
    svg.append(
      svgEl('circle', {
        cx: 11,
        cy: 11,
        r: 7,
        fill: 'none',
        stroke: 'var(--p4)',
        'stroke-width': 2.5,
        'stroke-dasharray': '4 3',
      })
    );
  } else {
    const color = { p1: 'var(--p1)', p2: 'var(--p2)', p3: 'var(--p3)', p4: 'var(--p4)' }[kind] ?? 'var(--p4)';
    svg.append(svgEl('circle', { cx: 11, cy: 11, r: 8, fill: color }));
  }
  return svg;
}

// The sign of one priority, as a glyph kind: the glyph of each priority, and
// the hollow sign of the "not rated yet" counter for the CVEs the data has not
// rated, never the dashed circle of "check by hand", so the two are
// told apart. Pure: it names a kind and draws nothing, so the tests hold the
// rule without a page.
const PRIORITY_GLYPH_KIND = { 'P1+': 'p1x', P1: 'p1', P2: 'p2', P3: 'p3', P4: 'p4' };
export function signFor(priority) {
  return PRIORITY_GLYPH_KIND[priority] || 'hand';
}

// The glyph of one deadline: red diamond for 3 days, orange for 14, violet
// for 60, grey for "at the next upgrade".
export function deadlineGlyph(days) {
  if (days === 3) return glyph('p1x');
  if (days === 14) return glyph('p1');
  if (days === 60) return glyph('p2');
  return glyph('p4');
}

// One count sign: the deadline's glyph and the number, so colour is never the
// only sign and the number is always there.
export function sign(glyphKind, n) {
  const span = el('span', 'sign');
  span.setAttribute('aria-hidden', 'true');
  span.append(glyph(glyphKind));
  span.append(el('b', null, String(n)));
  return span;
}

// The "Show N more" button of a list: one focus key, so the focus restore
// finds it again after the re-render, and one click for the caller's flip.
export function moreButton(text, focusKey, onMore, className) {
  const button = el('button', className, text);
  button.type = 'button';
  button.dataset.focusKey = focusKey;
  button.addEventListener('click', onMore);
  return button;
}

// The way back from an opened list: "Show less", which floats at the bottom of
// the window while the list is on screen and rests at its end (.list-less in
// styles.css). It must be the last child of the box that holds the list alone.
export function lessButton(focusKey, onLess) {
  const wrap = el('div', 'list-less');
  const button = moreButton('Show less', focusKey, onLess, null);
  const arrow = el('span', null, '↑');
  arrow.setAttribute('aria-hidden', 'true');
  button.append(' ', arrow);
  wrap.append(button);
  return wrap;
}

// After "Show less" the page is thousands of pixels shorter: the head of the
// list comes back into view when it was above it, and the cursor stands on the
// button that opens the list again.
export function backToHead(head, button) {
  if (head && head.getBoundingClientRect().top < 0) head.scrollIntoView({ block: 'start' });
  if (button) button.focus({ preventScroll: true });
}

// Which kind of icon a system gets: its filled logo, the role's or its own line
// path, or a plain box. Never letters. The logo is looked up with hasOwn, so
// a kind like "constructor" or "toString" is an unknown kind and gets the
// plain box, never a built-in member.
export function iconKindFor(kind, roleIcons) {
  if (Object.hasOwn(PRODUCT_LOGOS, kind)) return 'logo';
  if (roleIcons && roleIcons.get(kind)) return 'line';
  return 'box';
}

// The lightness of a logo colour, as in the prototype. Pure for the tests.
export function lum(hex) {
  const n = parseInt(hex, 16);
  return (0.3 * (n >> 16) + 0.59 * ((n >> 8) & 255) + 0.11 * (n & 255)) / 255;
}

// The relative lightness the WCAG ratio uses, and the ratio of two colours.
function relLum(hex) {
  const n = parseInt(hex, 16);
  const f = (v) => {
    v /= 255;
    return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * f((n >> 16) & 255) + 0.7152 * f((n >> 8) & 255) + 0.0722 * f(n & 255);
}

export function contrastTo(a, b) {
  const la = relLum(String(a).replace('#', ''));
  const lb = relLum(String(b).replace('#', ''));
  return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
}

function mixToHex(a, b, t) {
  const pa = parseInt(a, 16);
  const pb = parseInt(b, 16);
  const ch = (s) => {
    const ca = (pa >> s) & 255;
    return Math.round(ca + (((pb >> s) & 255) - ca) * t);
  };
  return ((ch(16) << 16) | (ch(8) << 8) | ch(0)).toString(16).padStart(6, '0');
}

function themeDark() {
  const t = document.documentElement.getAttribute('data-theme');
  if (t) return t === 'dark';
  return window.matchMedia('(prefers-color-scheme: dark)').matches;
}

// The fill of a logo: kept as readable on the panel as the text is. A logo
// too light for a light page darkens, one too dark for a dark page lightens,
// step by step, until it reaches 4.5 against the panel, so an icon-only
// button keeps its contrast like the buttons with words do.
export function logoFill(hex, dark) {
  let h = String(hex).replace('#', '');
  const bg = dark ? '1a1b1e' : 'ffffff';
  const towards = dark ? 'ffffff' : '000000';
  for (let i = 0; i < 10; i++) {
    if (contrastTo(h, bg) >= 4.5) return '#' + h;
    h = mixToHex(h, towards, 0.15);
  }
  return '#' + h;
}

// The initials of a name, the last resort of an icon: the first letters of
// the words, at most two.
export function initialsOf(name) {
  const letters = String(name)
    .split(/\s+/)
    .map((word) => (word.match(/[a-z0-9]/i) || [''])[0].toUpperCase())
    .join('')
    .slice(0, 2);
  return letters || '?';
}

// One icon function for the whole page: the product's logo when the
// environment data knows the product by its name or a CPE name, else the line
// icon of its kind, else the initials of its name. sources: {logoFor, lineIcons}.
// The logo is looked up with hasOwn, so a name of a built-in member is no
// logo.
export function rowIconNode(name, kind, sources = {}) {
  const box = el('span', 'icon');
  box.setAttribute('aria-hidden', 'true');
  const logo = sources.logoFor ? sources.logoFor(name, kind) : null;
  if (logo) {
    const svg = svgEl('svg', { viewBox: '0 0 24 24' });
    svg.append(svgEl('path', { fill: logoFill(logo[0], themeDark()), d: logo[1] }));
    box.append(svg);
    return box;
  }
  const line = sources.lineIcons && sources.lineIcons.get(kind);
  if (line) {
    const svg = svgEl('svg', { viewBox: '0 0 24 24' });
    svg.append(
      svgEl('path', {
        fill: 'none',
        stroke: 'currentColor',
        'stroke-width': 1.6,
        'stroke-linecap': 'round',
        'stroke-linejoin': 'round',
        d: line,
      })
    );
    box.append(svg);
    return box;
  }
  box.append(document.createTextNode(initialsOf(name)));
  return box;
}

// The icon of one system: the product's filled logo when we have one, else a
// line icon (its own or its role's), else a plain box, never letters.
export function iconNode(kind, name, roleIcons, iconPath) {
  const box = el('span', 'icon');
  box.setAttribute('aria-hidden', 'true');
  const kindOf = iconKindFor(kind, roleIcons);
  if (kindOf === 'logo') {
    const logo = PRODUCT_LOGOS[kind];
    const svg = svgEl('svg', { viewBox: '0 0 24 24' });
    svg.append(svgEl('path', { fill: logoFill(logo[0], themeDark()), d: logo[1] }));
    box.append(svg);
    return box;
  }
  const svg = svgEl('svg', { viewBox: '0 0 24 24' });
  const line = roleIcons && roleIcons.get(kind);
  if (line) {
    svg.append(svgEl('path', { fill: 'none', stroke: 'currentColor', 'stroke-width': 1.6, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', d: line }));
  } else if (iconPath) {
    // the entity's own path from the library, so no entry is an empty square
    svg.append(svgEl('path', { fill: 'none', stroke: 'currentColor', 'stroke-width': 1.6, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', d: iconPath }));
  } else {
    // no path anywhere: the first letter of the name, never an empty square
    const letter = String(name || kind || '?').trim().charAt(0).toUpperCase() || '?';
    svg.append(svgEl('circle', { cx: 12, cy: 12, r: 10, fill: 'none', stroke: 'currentColor', 'stroke-width': 1.4 }));
    const text = svgEl('text', {
      x: 12,
      y: 16.5,
      'text-anchor': 'middle',
      'font-size': 12,
      'font-weight': 650,
      fill: 'currentColor',
    });
    text.textContent = letter;
    svg.append(text);
  }
  box.append(svg);
  return box;
}

// --- focus that survives a re-render ------------------------------------
// The page rebuilds its lists often (every lookup answer, every change). The
// focus must stay where it was: an element that is rebuilt carries the same
// data-focus-key, so focus can be put back on the same control.

let focusKey = null;
let focusSel = null;

export function captureFocus() {
  const active = document.activeElement;
  if (!active || !active.dataset || active.dataset.focusKey === undefined) {
    focusKey = null;
    return;
  }
  focusKey = active.dataset.focusKey;
  focusSel =
    typeof active.selectionStart === 'number' ? [active.selectionStart, active.selectionEnd] : null;
}

export function restoreFocus() {
  if (focusKey === null) return;
  const key = focusKey;
  const sel = focusSel;
  focusKey = null;
  focusSel = null;
  // the keys are unique across the page, so one search finds the same control
  const target = document.querySelector('[data-focus-key="' + cssEscape(key) + '"]');
  if (!target) return;
  target.focus({ preventScroll: true });
  if (sel && typeof target.setSelectionRange === 'function') {
    try {
      target.setSelectionRange(sel[0], sel[1]);
    } catch {
      // some inputs refuse a selection: the focus itself is what matters
    }
  }
}

// CSS.escape is not in every browser this page must run in; this covers the
// keys used here (plain words, dashes and colons).
export function cssEscape(value) {
  return String(value).replace(/(["\\])/g, '\\$1');
}

// --- the visible confirmation ---------------------------------------------
// The moments that were told only to a screen reader (the save, the copy) now
// show their sentence too: one line at the bottom of the screen, four seconds,
// where one looks. The live region still carries it for the reader.

let toastTimer = null;
let toastHover = false;
let toastFocus = false;

// The toast with an action (the Undo) goes after twelve seconds, so
// it never covers the bottom of a phone for ever; while the pointer stands on
// it or the focus is in it, it stays, and four seconds after they both leave it
// goes. A toast without an action goes after four seconds, as before.
function scheduleToast(ms) {
  clearTimeout(toastTimer);
  const node = document.getElementById('cpv-toast');
  if (!node || node.hidden) return;
  toastTimer = setTimeout(() => {
    node.hidden = true;
  }, ms);
}

export function toast(text, action) {
  let node = document.getElementById('cpv-toast');
  if (!node) {
    node = el('div', 'cpv-toast');
    node.id = 'cpv-toast';
    document.body.append(node);
    node.addEventListener('mouseenter', () => {
      toastHover = true;
      clearTimeout(toastTimer);
    });
    node.addEventListener('mouseleave', () => {
      toastHover = false;
      if (!toastFocus) scheduleToast(4000);
    });
    node.addEventListener('focusin', () => {
      toastFocus = true;
      clearTimeout(toastTimer);
    });
    node.addEventListener('focusout', () => {
      toastFocus = false;
      if (!toastHover) scheduleToast(4000);
    });
  }
  node.replaceChildren();
  node.append(document.createTextNode(text));
  toastHover = false;
  toastFocus = false;
  node.hidden = false;
  if (action) {
    // the undo of a hide: the toast stays until it is used or its time goes. A
    // toast with a control is not hidden from the reader.
    const button = el('button', 'link', action.text);
    button.type = 'button';
    button.addEventListener('click', () => {
      clearTimeout(toastTimer);
      node.hidden = true;
      action.run();
    });
    node.append(' ', button);
    node.removeAttribute('aria-hidden');
    scheduleToast(12000);
  } else {
    // the reader is told through the live region already; this is the part
    // where one looks, so it stays out of the reader's way
    node.setAttribute('aria-hidden', 'true');
    scheduleToast(4000);
  }
}

// --- the live region ------------------------------------------------------

export function makeAnnouncer(node) {
  let timer = null;
  return {
    say(message) {
      node.textContent = '';
      clearTimeout(timer);
      // one tick later so the same text replacing itself is announced again
      timer = setTimeout(() => {
        node.textContent = message;
      }, 30);
    },
  };
}