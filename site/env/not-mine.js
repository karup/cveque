// The list of products a person does not have ("I don't have PHP"), kept in
// this browser only: its own localStorage key, never in a request and never in
// the address. An entry is {product: "php:php" | null, name: "PHP"}; the name
// is text and reaches the page as text only.
//
// A row of the world belongs to the list when its product id is the same, or
// when either side has no id and the names are the same (upper and lower case
// alike). Never a part of a name: "PHP" does not hide "phpMyAdmin". An entity
// product knows several ids (the cpe list of the environment data); all of
// them count, through the idsOf the page gives.
//
// Pure: the storage goes in, and so does the window of the storage event. No
// DOM, no fetch, and no view holds a rule of its own.

import { readStored, writeStored, removeStored } from '../keys.js';
import { fmtInt } from '../logic.js';

// The one key of the list, beside the other cveque- keys of site/keys.js.
export const NOT_MINE_KEY = 'cveque-not-mine';
// At most this many entries; the newest stay when the list is full.
export const MAX_ENTRIES = 200;
// A name is cut at this many characters before it is saved.
export const MAX_NAME = 100;
// The button "I don't have PHP" holds the product's name while the whole text
// stays within this many characters; above it the button says "I don't have
// this".
export const HIDE_BUTTON_MAX = 24;

// The name as the list saves it: text, trimmed, cut at MAX_NAME.
export function cleanName(name) {
  return String(name == null ? '' : name).trim().slice(0, MAX_NAME);
}

// One entry as the list saves it: {product, name}, the product a text id or
// null. Nothing else stands in the storage, and a foreign shape is no entry.
export function cleanEntry(entry) {
  if (!entry || typeof entry !== 'object') return null;
  const product = typeof entry.product === 'string' && entry.product.trim() ? entry.product.trim() : null;
  // a name that is not text is a foreign shape, not a name
  const name = typeof entry.name === 'string' ? cleanName(entry.name) : '';
  if (!product && !name) return null;
  return { product, name };
}

// The list as the storage holds it: a broken or foreign text is an empty
// list, never an error.
export function readList(storage) {
  let raw = null;
  try {
    raw = readStored(storage, NOT_MINE_KEY);
  } catch {
    return [];
  }
  if (!raw) return [];
  let parsed = null;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return [];
  }
  if (!Array.isArray(parsed)) return [];
  const out = [];
  for (const item of parsed) {
    const entry = cleanEntry(item);
    if (entry) out.push(entry);
  }
  return out.slice(-MAX_ENTRIES);
}

// The list as the storage holds it, written through the one write of keys.js.
export function writeList(storage, entries) {
  const list = (entries || []).map(cleanEntry).filter(Boolean).slice(-MAX_ENTRIES);
  writeStored(storage, NOT_MINE_KEY, JSON.stringify(list));
}

/**
 * Whether one entry covers one row. `row` is a row of the world or an
 * entry-like {product, name}; `idsOf(id)` gives the other ids of the same
 * entity product (the cpe list of the environment data), or nothing. Pure.
 */
export function rowBelongs(entry, row, idsOf) {
  if (!entry || !row) return false;
  const ep = typeof entry.product === 'string' && entry.product ? entry.product : null;
  const rp = typeof row.product === 'string' && row.product ? row.product : null;
  if (ep && rp) {
    if (ep === rp) return true;
    // an entity product knows several ids: all of them count
    const family = idsOf ? idsOf(ep) : null;
    if (Array.isArray(family) && family.includes(rp)) return true;
    const other = idsOf ? idsOf(rp) : null;
    if (Array.isArray(other) && other.includes(ep)) return true;
    return false;
  }
  // when either side has no id, the names decide, and never a part of one
  const en = String(entry.name || '').trim().toLowerCase();
  const rn = String(row.name || '').trim().toLowerCase();
  if (!en || !rn) return false;
  return en === rn;
}

// The button of a world row: the product's name while the whole text stays
// within HIDE_BUTTON_MAX characters, "I don't have this" above it.
export function hideText(name) {
  const n = cleanName(name);
  const text = n ? "I don't have " + n : "I don't have this";
  return text.length > HIDE_BUTTON_MAX ? "I don't have this" : text;
}

// The sentence of a hide (task 72): the product, how many CVEs went with it
// and how many of them were attacked. Pure.
export function hiddenSentence(name, n, attacked) {
  return (
    (name || 'This product') +
    ' is hidden, ' +
    fmtInt(n) +
    (n === 1 ? ' CVE' : ' CVEs') +
    (attacked > 0 ? ', ' + fmtInt(attacked) + ' of them attacked' : '') +
    '.'
  );
}

// The line under a list heading: how many CVEs of the rows the list stands at
// are left out, the products named in the whole form (three at most, then
// "and N more"), and the attacked among the hidden ones. The short form names
// none of them. When none of the products' CVEs stands in these rows, the line
// says so. Pure: the counts go in, from the split() of exactly those rows.
export function lineText(entries, counts, short) {
  const list = entries || [];
  if (!list.length) return '';
  const c = counts || {};
  const hidden = Number(c.hidden) || 0;
  const attacked = Number(c.attacked) || 0;
  const names = list.slice(0, 3).map((entry) => entry.name || 'this');
  const named = names.join(', ') + (list.length > 3 ? ' and ' + (list.length - 3) + ' more' : '');
  if (!hidden) {
    const their = list.length === 1 ? 'its' : 'their';
    return short
      ? 'Hidden: ' + named + '.'
      : 'Hidden: ' + named + '. None of ' + their + ' CVEs is in this list.';
  }
  const head = hidden === 1 ? '1 CVE hidden' : fmtInt(hidden) + ' CVEs hidden';
  const struck = attacked === 1 ? ' It is attacked.' : attacked > 1 ? ' ' + fmtInt(attacked) + ' of them attacked.' : '';
  if (short) return head + '.' + struck;
  return head + ': ' + named + '.' + struck;
}

/**
 * The list of one browser. createNotMine({storage, idsOf, onChange, win})
 * gives read, write, add, remove, clear, takeOff, belongs(row) and
 * split(rows) -> {shown, hidden, attackedHidden}. `onChange` is told after
 * every change and after the storage event of another tab, and `win` (the
 * window, when there is one) is watched for that event. Pure of the page: the
 * storage and the ids of an entity product go in.
 */
export function createNotMine({ storage, idsOf, onChange, win } = {}) {
  let entries = readList(storage);
  const families = typeof idsOf === 'function' ? idsOf : () => null;

  function save() {
    // an empty list leaves no trace of itself in the storage
    if (!entries.length) removeStored(storage, NOT_MINE_KEY);
    else writeList(storage, entries);
    if (onChange) onChange(entries.slice());
  }

  function belongs(row) {
    return entries.some((entry) => rowBelongs(entry, row, families));
  }

  // The rows in two lists: the shown ones and the hidden ones, and how many
  // of the hidden ones attackers use already (P1+). The priority changes
  // nowhere: the person said they do not have the product.
  function split(rows) {
    const shown = [];
    const hidden = [];
    let attackedHidden = 0;
    for (const row of rows || []) {
      if (belongs(row)) {
        hidden.push(row);
        if (row && row.priority === 'P1+') attackedHidden += 1;
      } else shown.push(row);
    }
    return { shown, hidden, attackedHidden };
  }

  // Add one entry, when the list does not hold its product already. A full
  // list keeps its newest entries.
  function add(entry) {
    const clean = cleanEntry(entry);
    if (!clean) return false;
    // the product is on the list already, by its id, by one of the ids of its
    // entity, or by its name when one side has no id
    if (entries.some((have) => rowBelongs(have, clean, families))) return false;
    entries = [...entries, clean];
    if (entries.length > MAX_ENTRIES) entries = entries.slice(entries.length - MAX_ENTRIES);
    save();
    return true;
  }

  // Take one entry off: the ones that cover this product (an entry and a row
  // of the same product are the same product, ids and all).
  function remove(entry) {
    const clean = cleanEntry(entry);
    if (!clean) return false;
    const next = entries.filter((have) => !rowBelongs(have, clean, families));
    if (next.length === entries.length) return false;
    entries = next;
    save();
    return true;
  }

  // The same rule from the other side: a product that joins the drawing takes
  // its entry off the list ("I run this", the search, a stack, a layout, a
  // file).
  function takeOff(row) {
    return remove(row);
  }

  // Every entry goes: the "Show all" of the line.
  function clear() {
    if (!entries.length) return false;
    entries = [];
    save();
    return true;
  }

  // Read the storage again, after another tab changed it.
  function reread() {
    entries = readList(storage);
  }

  if (win && typeof win.addEventListener === 'function') {
    win.addEventListener('storage', (event) => {
      // a clear of the storage (key null) and this key alone concern the list
      if (event && event.key !== null && event.key !== NOT_MINE_KEY) return;
      reread();
      if (onChange) onChange(entries.slice());
    });
  }

  return {
    read: () => entries.slice(),
    write: (list) => {
      entries = (list || []).map(cleanEntry).filter(Boolean).slice(-MAX_ENTRIES);
      writeList(storage, entries);
      if (onChange) onChange(entries.slice());
    },
    add,
    remove,
    clear,
    takeOff,
    belongs,
    split,
    reread,
  };
}
