// The product search: the same answer and the same order the library gives,
// from the knowledge the export delivers (environment.entities and
// environment.products). The search rules are the library's, already in
// site/env/search.js and proven there with the same cases; this file adds the
// reading of the knowledge and the guard on the input, and changes no rule.

import { search, whyOf, normalize } from '../env/search.js';
import { LocalError, ERROR_CODES } from './errors.js';

// The knowledge is small today (51 entities and 156 products); the cap is a
// guard against a wrong or hostile file, not a format limit.
const MAX_ENTRIES = 100000;

// The search box text: the query is lower cased and matched word by word, so
// a very long text only costs time. The API's own product search asks for 2
// to 64 characters; this is looser (a word of one letter is a fair question)
// but bounded, so a huge text cannot hang the page.
const MAX_QUERY = 256;

function fail(code, message) {
  throw new LocalError(code, message);
}

function checkStrings(value, what, where) {
  if (value == null) return [];
  if (!Array.isArray(value)) fail(ERROR_CODES.VALIDATION, where + ' holds ' + what + ' that is not a list.');
  const out = [];
  for (const item of value) {
    if (typeof item !== 'string') {
      fail(ERROR_CODES.VALIDATION, where + ' holds ' + what + ' that is not text.');
    }
    if (item !== '') out.push(item);
  }
  return out;
}

/**
 * knowledgeEntries(environment) gives the search entries of the knowledge:
 * the entities first, then the products, each {id, name, aliases, tags,
 * order, product}. The knowledge is the environment file of the set; a wrong
 * one is an error, never a wrong answer.
 */
export function knowledgeEntries(environment) {
  if (!environment || typeof environment !== 'object' || Array.isArray(environment)) {
    fail(ERROR_CODES.VALIDATION, 'The knowledge is not readable.');
  }
  const entities = environment.entities;
  const products = environment.products;
  if (!Array.isArray(entities) || !Array.isArray(products)) {
    fail(ERROR_CODES.VALIDATION, 'The knowledge names no entities or products.');
  }
  if (entities.length + products.length > MAX_ENTRIES) {
    fail(ERROR_CODES.VALIDATION, 'The knowledge is larger than the page reads.');
  }
  const entries = [];
  const push = (item, product) => {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      fail(ERROR_CODES.VALIDATION, 'The knowledge holds an entry that is not an entry.');
    }
    if (typeof item.id !== 'string' || item.id === '') {
      fail(ERROR_CODES.VALIDATION, 'The knowledge holds an entry without an id.');
    }
    if (item.name != null && typeof item.name !== 'string') {
      fail(ERROR_CODES.VALIDATION, 'The knowledge holds an entry without a name.');
    }
    entries.push({
      id: item.id,
      name: item.name || item.id,
      aliases: checkStrings(item.aliases, 'aliases', 'An entry'),
      tags: checkStrings(item.tags, 'tags', 'An entry'),
      order: typeof item.order === 'number' && Number.isFinite(item.order) ? item.order : 0,
      product: !!product,
    });
  };
  for (const item of entities) push(item, false);
  for (const item of products) push(item, true);
  return entries;
}

/**
 * searchKnowledge(knowledge, text, options) answers the search box: the
 * entries in the order the library gives them, up to options.limit when it is
 * set. The text is the query as it came; empty text gives nothing. A wrong
 * text is an error, never a wrong answer.
 */
export function searchKnowledge(knowledge, text, { limit = null } = {}) {
  if (typeof text !== 'string') {
    fail(ERROR_CODES.VALIDATION, 'A search needs text.');
  }
  if (text.length > MAX_QUERY) {
    fail(ERROR_CODES.VALIDATION, 'That search is longer than the search box takes.');
  }
  if (limit != null && (!Number.isSafeInteger(limit) || limit < 0)) {
    fail(ERROR_CODES.VALIDATION, 'The limit is wrong.');
  }
  const entries = knowledgeEntries(knowledge);
  const hits = search(entries, text);
  return limit == null ? hits : hits.slice(0, limit);
}

// The library search and its helpers, for the page: whyOf says why an entry
// was found when it is not the name, normalize is the query cleaning.
export { search, whyOf, normalize };
