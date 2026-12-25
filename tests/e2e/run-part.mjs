// One part of the end-to-end run, in its own node process. It builds the
// check and the open of the helpers, reads the shared servers from the
// environment the runner gave it, runs the part's default function, and
// closes every page it opened when it ends, so no browser is left.
//
//   node tests/e2e/run-part.mjs tests/e2e/parts/01-list.mjs
//
// Exit: 0 every check passed, 1 some checks failed, 2 the part could not
// start, 3 the part crashed.
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { makeCheck, makeOpen } from './helpers.mjs';

const partFile = path.resolve(process.argv[2] || '');
const partName = path.basename(partFile, '.mjs');
if (!process.argv[2]) {
  console.error('usage: node tests/e2e/run-part.mjs <part file>');
  process.exit(2);
}

const { check, stats } = makeCheck();
const { open, closeAll } = makeOpen();

let ending = false;
function end(code) {
  if (ending) return;
  ending = true;
  closeAll();
  process.exit(code);
}
process.on('exit', () => closeAll());
process.on('SIGINT', () => end(1));
process.on('SIGTERM', () => end(1));
const crash = (err) => {
  const why = err && err.message ? err.message : String(err);
  console.log('FAIL ' + partName + ' crashed - ' + why);
  end(3);
};
process.on('uncaughtException', crash);
process.on('unhandledRejection', crash);

const servers = {
  main: process.env.E2E_MAIN || '',
  error: process.env.E2E_ERR || '',
  noData: process.env.E2E_NODATA || '',
  slow: process.env.E2E_SLOW || '',
};
const ports = {
  main: Number(process.env.E2E_MAIN_PORT) || 0,
  error: Number(process.env.E2E_ERR_PORT) || 0,
  noData: Number(process.env.E2E_NODATA_PORT) || 0,
  slow: Number(process.env.E2E_SLOW_PORT) || 0,
};

let part;
try {
  part = (await import(pathToFileURL(partFile).href)).default;
} catch (err) {
  console.error('the part could not be loaded: ' + (err && err.message ? err.message : String(err)));
  process.exit(2);
}
if (typeof part !== 'function') {
  console.error('the part file has no default export: ' + partFile);
  process.exit(2);
}

try {
  await part({ open, check, servers, ports });
} catch (err) {
  crash(err);
}
const { failures } = stats();
end(failures === 0 ? 0 : 1);