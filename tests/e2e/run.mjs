// The end-to-end runner. It starts the shared dev servers once, then runs the
// parts of tests/e2e/parts/ in separate node processes, at most E2E_JOBS (1 to
// 8, default 4) at once, the longest first. A part runs in its own process, so
// one part cannot change what the servers give to another; a part that needs
// its own server starts it. Ports are free ports asked from the system, never
// a random guess.
//
//   node tests/e2e/run.mjs                 every part
//   node tests/e2e/run.mjs latest stacks   only the parts whose name holds a word
//   E2E_JOBS=2 node tests/e2e/run.mjs      two parts at once
//
// The output: every part's lines together, prefixed by nothing, in part order;
// at the end the seconds of each part, the number of PASS and FAIL, and the
// last line "e2e: all checks passed" or the names of the failed checks. A part
// that crashes or says nothing for 3 minutes is a failure with its name.
// Servers and browsers are stopped in every case, also at Ctrl+C.
// Run with `npm run e2e`; `node --test tests/` does not run this file.
import { spawn } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { findChrome, sleep, startServer, getFreePort } from './helpers.mjs';

const E2E_DIR = path.dirname(fileURLToPath(import.meta.url));
const PARTS_DIR = path.join(E2E_DIR, 'parts');
const RUN_PART = path.join(E2E_DIR, 'run-part.mjs');
const SILENCE_MS = 3 * 60 * 1000; // a part that says nothing this long is a failure

// The runner runs the longest parts first; each part names its own length.
function estimateOf(file) {
  const text = readFileSync(path.join(PARTS_DIR, file), 'utf8');
  const m = text.match(/estimate:\s*(\d+)/);
  return m ? Number(m[1]) : 20;
}

// Stop a part and everything it started (its Chrome and its servers).
function killTree(child) {
  try {
    if (process.platform === 'win32') {
      spawn('taskkill', ['/F', '/T', '/PID', String(child.pid)], { stdio: 'ignore' });
    } else {
      // the part runs as its own process group, so the whole tree goes at once
      try {
        process.kill(-child.pid, 'SIGKILL');
      } catch {
        child.kill('SIGKILL');
      }
    }
  } catch {
    try {
      child.kill();
    } catch {
      // already gone
    }
  }
}

async function main() {
  const chrome = findChrome();
  if (!chrome) {
    if (process.env.E2E_ALLOW_SKIP === '1') {
      console.log('SKIP: no Chrome found, and E2E_ALLOW_SKIP=1 allows skipping');
      process.exit(0);
    }
    console.error('No Chrome found. Set CHROME_PATH or install Chrome; E2E_ALLOW_SKIP=1 skips instead.');
    process.exit(1);
  }

  // The parts to run: every part, or only those whose name holds a word.
  const words = process.argv.slice(2).map((w) => w.toLowerCase());
  const all = readdirSync(PARTS_DIR).filter((f) => /^\d\d-.*\.mjs$/.test(f)).sort();
  const selected = words.length ? all.filter((f) => words.some((w) => f.toLowerCase().includes(w))) : all;
  if (selected.length === 0) {
    console.error('no part matches: ' + words.join(', '));
    process.exit(1);
  }
  const jobs = Math.min(8, Math.max(1, Math.floor(Number(process.env.E2E_JOBS) || 4)));

  // The shared servers, started once. They build their data an hour ago
  // (task 70), so the data is never old and no result depends on the day the
  // run happens. A part that needs another server starts it itself.
  const freshAt = new Date(Date.now() - 60 * 60 * 1000).toISOString();
  const serverChildren = [];
  const servers = {};
  const ports = {};
  for (const [key, mode] of [['main', 'plain'], ['error', 'error'], ['noData', 'no_data'], ['slow', 'slow']]) {
    const port = await getFreePort();
    serverChildren.push(await startServer(mode, port, freshAt));
    servers[key] = 'http://127.0.0.1:' + port;
    ports[key] = port;
  }

  let stopping = false;
  const runningParts = new Set();
  const stopServers = () => {
    for (const child of serverChildren) {
      try {
        child.kill();
      } catch {
        // already gone
      }
    }
  };
  const stopAll = () => {
    if (stopping) return;
    stopping = true;
    for (const entry of runningParts) killTree(entry.child);
    stopServers();
  };
  process.on('SIGINT', stopAll);
  process.on('SIGTERM', stopAll);
  process.on('exit', stopServers);

  // The parts, the longest first, then by name; the output stays in part order.
  const queue = selected
    .map((file) => ({ file, estimate: estimateOf(file) }))
    .sort((a, b) => b.estimate - a.estimate || a.file.localeCompare(b.file));
  const order = selected.slice(); // the fixed output order, by part name
  const results = new Map();
  const summary = [];
  const started = Date.now();

  const launch = (item) => {
    const child = spawn(process.execPath, [RUN_PART, path.join(PARTS_DIR, item.file)], {
      env: {
        ...process.env,
        E2E_MAIN: servers.main,
        E2E_ERR: servers.error,
        E2E_NODATA: servers.noData,
        E2E_SLOW: servers.slow,
        E2E_MAIN_PORT: String(ports.main),
        E2E_ERR_PORT: String(ports.error),
        E2E_NODATA_PORT: String(ports.noData),
        E2E_SLOW_PORT: String(ports.slow),
      },
      stdio: ['ignore', 'pipe', 'pipe'],
      detached: process.platform !== 'win32',
    });
    const entry = {
      file: item.file,
      child,
      out: '',
      last: Date.now(),
      start: Date.now(),
      timedOut: false,
      done: false,
      code: null,
      seconds: 0,
    };
    runningParts.add(entry);
    child.stdout.setEncoding('utf8');
    child.stdout.on('data', (chunk) => {
      entry.out += chunk;
      entry.last = Date.now();
    });
    child.stderr.setEncoding('utf8');
    child.stderr.on('data', (chunk) => {
      entry.out += chunk;
      entry.last = Date.now();
    });
    child.on('close', (code) => {
      entry.done = true;
      entry.code = code;
      entry.seconds = (Date.now() - entry.start) / 1000;
      runningParts.delete(entry);
      results.set(entry.file, entry);
    });
  };

  // The watchdog: a part that says nothing for 3 minutes is a failure with its
  // name, and its whole tree is stopped.
  const watchdog = setInterval(() => {
    const now = Date.now();
    for (const entry of runningParts) {
      if (!entry.done && !entry.timedOut && now - entry.last > SILENCE_MS) {
        entry.timedOut = true;
        killTree(entry.child);
      }
    }
  }, 2000);

  // The output of one finished part: its lines, then the failure of the part
  // itself when it crashed, went silent or could not start.
  let pass = 0;
  let fail = 0;
  const failed = [];
  let nextIdx = 0;
  const flush = () => {
    while (nextIdx < order.length) {
      const file = order[nextIdx];
      const entry = results.get(file);
      if (!entry) break;
      const name = path.basename(file, '.mjs');
      if (entry.out) process.stdout.write(entry.out.endsWith('\n') ? entry.out : entry.out + '\n');
      let p = 0;
      let f = 0;
      for (const line of entry.out.split('\n')) {
        if (line.startsWith('PASS ')) p += 1;
        else if (line.startsWith('FAIL ')) {
          f += 1;
          failed.push(line.slice(5).split(' - ')[0]);
        }
      }
      const partFail = (why) => {
        console.log('FAIL ' + name + ' ' + why);
        f += 1;
        failed.push(name + ' ' + why);
      };
      if (entry.timedOut) partFail('silent for 3 minutes');
      else if (entry.code === null) partFail('was stopped');
      else if (entry.code === 2) partFail('could not start');
      else if (entry.code === 3 && !entry.out.includes(' crashed')) partFail('crashed');
      // whatever else ended it: a part never ends early without a failure
      else if (entry.code !== 0 && f === 0) partFail('ended with code ' + entry.code);
      else if (p + f === 0) partFail('checked nothing');
      pass += p;
      fail += f;
      summary.push(name + ': ' + entry.seconds.toFixed(1) + ' s, ' + p + ' PASS, ' + f + ' FAIL');
      nextIdx += 1;
    }
  };

  // Run: at most `jobs` parts at once, the longest first.
  while ((!stopping && queue.length > 0) || runningParts.size > 0) {
    while (!stopping && queue.length > 0 && runningParts.size < jobs) launch(queue.shift());
    await sleep(100);
    flush();
  }
  clearInterval(watchdog);
  flush();
  stopServers();

  if (stopping) {
    console.error('e2e: stopped');
    process.exit(130);
  }

  // At the end: the seconds of each part, the number of PASS and FAIL, and
  // the last line.
  const total = (Date.now() - started) / 1000;
  for (const line of summary) console.log(line);
  console.log('e2e: ' + pass + ' PASS, ' + fail + ' FAIL, in ' + total.toFixed(1) + ' s');
  if (fail === 0) {
    console.log('e2e: all checks passed');
    process.exit(0);
  }
  console.log('e2e: failed: ' + failed.join(', '));
  process.exit(1);
}

main();