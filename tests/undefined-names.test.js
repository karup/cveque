// The class of mistake behind "el is not defined": a name that is called in a
// module but neither declared, imported nor a global. The page only fails when
// that one line runs, so nothing else notices. This test reads every module in
// site/, strips comments, strings and regex literals, and reports every
// identifier that is called without a binding of its own.
//
// It is a plain scan, not a full parser: names are collected from the places a
// binding can sit (imports, const/let/var, function and class names, parameters,
// catch and for heads, method shorthands and assignments), and calls from
// identifiers followed by "(" that are not methods, keywords or declarations.
// The scan is conservative on purpose: a name bound anywhere in the file counts
// as bound, so it reports far too little rather than too much.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const SITE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'site');

const KEYWORDS = new Set([
  'if', 'for', 'while', 'switch', 'catch', 'return', 'typeof', 'instanceof', 'in', 'of',
  'new', 'delete', 'void', 'do', 'else', 'await', 'yield', 'super', 'function', 'class',
  'import', 'export', 'default', 'from', 'as', 'const', 'let', 'var', 'this', 'null',
  'true', 'false', 'undefined', 'NaN', 'Infinity', 'arguments', 'async',
]);

// The globals the page and the modules use without importing them.
const GLOBALS = new Set([
  'window', 'document', 'console', 'Math', 'JSON', 'Object', 'Array', 'Set', 'Map',
  'WeakMap', 'WeakSet', 'Promise', 'Number', 'String', 'Boolean', 'Symbol', 'Intl',
  'URL', 'URLSearchParams', 'localStorage', 'sessionStorage', 'setTimeout',
  'clearTimeout', 'setInterval', 'clearInterval', 'queueMicrotask', 'requestAnimationFrame',
  'cancelAnimationFrame', 'fetch', 'Blob', 'File', 'FileReader', 'DataTransfer',
  'TextDecoder', 'TextEncoder', 'crypto', 'performance', 'navigator', 'location',
  'history', 'self', 'globalThis', 'HTMLElement', 'HTMLButtonElement', 'HTMLInputElement',
  'Element', 'Node', 'CSS', 'getComputedStyle', 'matchMedia', 'ResizeObserver',
  'MutationObserver', 'IntersectionObserver', 'PointerEvent', 'KeyboardEvent',
  'MouseEvent', 'Event', 'CustomEvent', 'Error', 'TypeError', 'RangeError', 'isNaN',
  'isFinite', 'parseInt', 'parseFloat', 'encodeURIComponent', 'decodeURIComponent',
  'atob', 'btoa', 'structuredClone', 'WebSocket', 'Image', 'Audio', 'FormData',
  'DOMParser', 'XMLSerializer', 'alert', 'confirm', 'prompt', 'Date', 'RegExp',
  'Uint8Array', 'Uint8ClampedArray', 'Uint32Array', 'Int8Array', 'Int16Array',
  'Int32Array', 'Float32Array', 'Float64Array', 'BigUint64Array', 'BigInt',
  'ArrayBuffer', 'DataView', 'AbortController', 'DecompressionStream',
  'Response', 'Request', 'Headers', 'Range', 'DocumentFragment', 'Worker',
]);

function jsFiles(dir, out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) jsFiles(full, out);
    else if (entry.name.endsWith('.js')) out.push(full);
  }
  return out;
}

// Would a "/" at this place open a regex rather than divide? It does after an
// operator, a comma, a bracket or one of the words that end a head.
function regexMayStart(lastChar, lastWord) {
  if (lastChar === '') return true;
  if ('([{,;:=!&|?+-*%~^<>'.includes(lastChar)) return true;
  return ['return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void', 'do', 'else', 'yield', 'await', 'case'].includes(lastWord);
}

// Take comments, string literals and regex literals out, so their text is never
// read as code. The code inside a template's ${ } stays, and is scanned again.
function stripLiterals(src) {
  let out = '';
  let i = 0;
  const n = src.length;
  let lastChar = '';
  let lastWord = '';
  while (i < n) {
    const c = src[i];
    const d = src[i + 1];
    if (c === '/' && d === '/') {
      while (i < n && src[i] !== '\n') i += 1;
      continue;
    }
    if (c === '/' && d === '*') {
      i += 2;
      while (i < n && !(src[i] === '*' && src[i + 1] === '/')) i += 1;
      i += 2;
      continue;
    }
    if (c === '"' || c === "'" || c === '`') {
      const quote = c;
      i += 1;
      while (i < n) {
        if (src[i] === '\\') {
          i += 2;
          continue;
        }
        if (src[i] === quote) {
          i += 1;
          break;
        }
        if (quote === '`' && src[i] === '$' && src[i + 1] === '{') {
          i += 2;
          let depth = 1;
          const start = i;
          while (i < n && depth > 0) {
            if (src[i] === '{') depth += 1;
            else if (src[i] === '}') depth -= 1;
            else i += 1;
          }
          out += stripLiterals(src.slice(start, i)) + ' ';
          i += 1;
          continue;
        }
        i += 1;
      }
      out += ' ';
      lastChar = ' ';
      lastWord = '';
      continue;
    }
    if (c === '/' && regexMayStart(lastChar, lastWord)) {
      i += 1;
      let inClass = false;
      let closed = false;
      while (i < n) {
        if (src[i] === '\\') {
          i += 2;
          continue;
        }
        if (src[i] === '\n') break;
        if (src[i] === '[') inClass = true;
        else if (src[i] === ']') inClass = false;
        else if (src[i] === '/' && !inClass) {
          closed = true;
          break;
        }
        i += 1;
      }
      if (closed) {
        i += 1;
        while (i < n && 'gimsuy'.includes(src[i])) i += 1;
        out += ' 0 ';
        lastChar = 'x';
        lastWord = '';
        continue;
      }
      out += c;
      lastChar = c;
      i += 1;
      continue;
    }
    out += c;
    if (/\s/.test(c)) {
      if (c === '\n') lastWord = '';
    } else {
      lastChar = c;
      if (/[A-Za-z_$]/.test(c)) lastWord += c;
      else lastWord = '';
    }
    i += 1;
  }
  return out;
}

// Every name the file binds: imports, declarations, parameters, catch and for
// heads, method shorthands and assignment targets. Names that are called are
// left out, so a call inside a declaration is not mistaken for a binding.
function bindingsOf(code) {
  const names = new Set();
  const add = (text) => {
    for (const id of text.match(/[A-Za-z_$][\w$]*/g) || []) names.add(id);
  };
  const addNotCalled = (text) => {
    for (const m of text.matchAll(/([A-Za-z_$][\w$]*)/g)) {
      const after = text.slice(m.index + m[1].length);
      if (/^\s*\(/.test(after)) continue; // a call, not a binding
      if (text[m.index - 1] === '.') continue; // a property, not a binding
      names.add(m[1]);
    }
  };
  // import { a, b as c } / import d / import * as ns from '...'
  for (const m of code.matchAll(/\bimport\b[^;]*?\bfrom\b/g)) {
    for (const id of m[0].match(/[A-Za-z_$][\w$]*/g) || []) {
      if (id !== 'import' && id !== 'from' && id !== 'as') names.add(id);
    }
  }
  // const, let and var statements up to the semicolon
  for (const m of code.matchAll(/\b(?:const|let|var)\b[^;]*/g)) addNotCalled(m[0]);
  // function and class names, with their parameters
  for (const m of code.matchAll(/\b(?:function|class)\s*\*?\s*([A-Za-z_$][\w$]*)?\s*\(([^)]*)\)/g)) {
    if (m[1]) names.add(m[1]);
    addNotCalled(m[2]);
  }
  for (const m of code.matchAll(/\b(?:function|class)\s+\*?\s*([A-Za-z_$][\w$]*)/g)) names.add(m[1]);
  // arrows, with and without parentheses around the parameters
  for (const m of code.matchAll(/\(([^()]*)\)\s*=>/g)) addNotCalled(m[1]);
  for (const m of code.matchAll(/([A-Za-z_$][\w$]*)\s*=>/g)) names.add(m[1]);
  // blocks that are not calls: method shorthands, if and the like
  for (const m of code.matchAll(/(?:^|[{,;])\s*(?:async\s+|\*\s+|\bget\s+|\bset\s+)?([A-Za-z_$][\w$]*)\s*\([^()]*\)\s*\{/gm)) {
    names.add(m[1]);
  }
  // catch and for heads
  for (const m of code.matchAll(/\bcatch\s*\(\s*([A-Za-z_$][\w$]*)/g)) names.add(m[1]);
  for (const m of code.matchAll(/\bfor\s*\(\s*(?:const|let|var)?\s*([A-Za-z_$][\w$]*)\s+(?:of|in)\b/g)) names.add(m[1]);
  // assignment targets, class fields and plain names on their own line
  for (const m of code.matchAll(/([A-Za-z_$][\w$]*)\s*=(?!=|>)/g)) names.add(m[1]);
  return names;
}

// Every name that is called: an identifier followed by "(", that is not a
// method, a keyword, or a function or class declaration.
function callsOf(code) {
  const calls = new Set();
  for (const m of code.matchAll(/([A-Za-z_$][\w$]*)\s*\(/g)) {
    const name = m[1];
    if (code[m.index - 1] === '.') continue;
    if (KEYWORDS.has(name)) continue;
    const head = code.slice(Math.max(0, m.index - 14), m.index);
    if (/(?:function|class)\s*\*?\s*$/.test(head)) continue;
    calls.add(name);
  }
  return calls;
}

function undefinedNames(file) {
  const code = stripLiterals(readFileSync(file, 'utf8'));
  const names = bindingsOf(code);
  const bad = [];
  for (const name of callsOf(code)) {
    if (names.has(name) || GLOBALS.has(name) || KEYWORDS.has(name)) continue;
    bad.push(name);
  }
  return bad;
}

test('every module in site/ calls only names it declares, imports or globals', () => {
  const bad = [];
  for (const file of jsFiles(SITE)) {
    for (const name of undefinedNames(file)) {
      bad.push(path.relative(SITE, file).replaceAll('\\', '/') + ': ' + name);
    }
  }
  assert.deepEqual(bad, [], 'called but not declared, imported or global: ' + bad.join(', '));
});

test('the scan finds a called name with no import, the mistake of task 45', () => {
  const code = stripLiterals(
    "import { glyph } from './dom.js';\n" +
      "export function renderNote() {\n" +
      "  const undo = el('button', 'link', 'Undo');\n" +
      "  undo.type = 'button';\n" +
      "  return undo;\n" +
      "}\n"
  );
  const names = bindingsOf(code);
  const found = [...callsOf(code)].some(
    (name) => !names.has(name) && !GLOBALS.has(name) && !KEYWORDS.has(name)
  );
  assert.ok(found, 'el() with no import must be reported');
});