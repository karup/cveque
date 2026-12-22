// Times one synchronous redraw of the map with 25,000 points, against the
// ?perf=1 probe. Run with Chrome present; prints one number per round.
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { open, sleep, findChrome } from './cdp.mjs';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

async function main() {
  const chrome = findChrome();
  if (!chrome) {
    console.log('SKIP: no Chrome found');
    process.exit(0);
  }
  const port = 8970;
  const server = spawn(process.execPath, [path.join(REPO, 'dev.mjs'), '--mock', '--port=' + port], {
    stdio: 'ignore',
  });
  for (let i = 0; i < 60; i++) {
    try {
      await fetch('http://127.0.0.1:' + port + '/api/v1/health');
      break;
    } catch {
      await sleep(120);
    }
  }
  const page = await open('http://127.0.0.1:' + port + '/?perf=1');
  try {
    await page.ev(`document.querySelector('#sample-btn').click()`);
    for (let i = 0; i < 50; i++) {
      await sleep(150);
      if (await page.ev(`document.querySelectorAll('#table-body tr.row').length > 0`)) break;
    }
    const rounds = await page.ev(`(()=>{
      const s = window.__cvpState;
      const rows = [];
      for (let i = 0; i < 25000; i++) {
        rows.push({
          cve: 'CVE-2024-' + (100000 + i),
          priority: 'P2',
          cvss: { score: ((i * 37) % 100) / 10 },
          epss: { score: ((i * 53) % 1000) / 1000 },
          vendor: null, product: null, status: 'ok', reason: '',
        });
      }
      s.rows = rows;
      const times = [];
      for (let r = 0; r < 5; r++) times.push(Math.round(window.__cvpRedraw() * 10) / 10);
      return times;
    })()`);
    console.log('redraw ms with 25,000 points:', rounds.join(', '));
  } finally {
    page.close();
    server.kill();
  }
  process.exit(0);
}

main();
