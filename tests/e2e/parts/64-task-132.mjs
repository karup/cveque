// Part 64: the names people type that find nothing. "wordpress core
// 6.4.2" finds nothing with the whole text, the version cut and the edition
// cut; the filler word "core" falls away, the text without it answers with the
// whole machinery, and the version stays with the product: Enter adds WordPress
// with the version 6.4.2. "microsoft project" reads as the maker "microsoft"
// alone today, and the maker's biggest Windows products lead; the cut after a
// company word stays, and the exact product leads: our Microsoft Office entry
// (which holds microsoft:project in its cpe list) leads, and no Windows
// product does. The mock set is extended in a folder of its own (as part 62
// does) with the row of Microsoft Project; no check touches the network.
// estimate: 60 seconds (the runner runs the longest parts first)

import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { spawn } from 'node:child_process';
import { REPO, getFreePort, sleep, waitFor } from '../helpers.mjs';

// The row the part adds to the product list: Microsoft Project, with CVEs
// enough to stand on its own. The mock set already holds the id in the cpe
// list of our Microsoft Office entry.
const PROJECT_ROW = 'microsoft:project\t30';

// The mock set in a folder, with the row of Microsoft Project added. The file
// is renamed by its new sha256 and the index names it, because the reader
// checks both before it uses a file of the set.
function makeProjectSet(dir) {
  const packed = JSON.parse(zlib.gunzipSync(fs.readFileSync(path.join(REPO, 'mock', 'data.json.gz'))).toString('utf8'));
  const index = JSON.parse(Buffer.from(packed.files['index.json'], 'base64').toString('utf8'));
  const replace = (name, bytes) => {
    const sha = crypto.createHash('sha256').update(bytes).digest('hex');
    const dot = name.lastIndexOf('.');
    const first = name.indexOf('.');
    const newName = name.slice(0, first) + '.' + sha.slice(0, 16) + name.slice(dot);
    delete index.files[name];
    index.files[newName] = { bytes: bytes.length, sha256: sha };
    return { name: newName, bytes };
  };
  let added = false;
  for (const [name, b64] of Object.entries(packed.files)) {
    if (name === 'index.json') continue;
    let bytes = Buffer.from(b64, 'base64');
    let file = { name, bytes };
    if (/^products\.[0-9a-f]+\.txt$/.test(name)) {
      let text = bytes.toString('utf8');
      if (!text.endsWith('\n')) text += '\n';
      text += PROJECT_ROW + '\n';
      file = replace(name, Buffer.from(text, 'utf8'));
      added = true;
    }
    const full = path.join(dir, ...file.name.split('/'));
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, file.bytes);
  }
  if (!added) throw new Error('the mock set holds no product list');
  fs.writeFileSync(path.join(dir, 'index.json'), JSON.stringify(index));
}

async function startServer(dir, port) {
  const child = spawn(process.execPath, [path.join(REPO, 'dev.mjs'), '--port=' + port], {
    env: { ...process.env, CVEQUE_EXPORT: dir },
    stdio: 'ignore',
  });
  for (let i = 0; i < 60; i++) {
    try {
      await fetch('http://127.0.0.1:' + port + '/data/index.json');
      return child;
    } catch {
      await sleep(120);
    }
  }
  child.kill();
  throw new Error('dev server did not start on port ' + port);
}

export default async function ({ open, check }) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cpv-64-'));
  const port = await getFreePort();
  let server = null;
  try {
    makeProjectSet(dir);
    server = await startServer(dir, port);
    const base = 'http://127.0.0.1:' + port;

    // Type a text into the "Add a system" field of the empty page and wait
    // for its list to answer it, as a person does.
    const typeWord = (pg, word) =>
      pg.ev(
        `(() => { const i = document.getElementById('empty-q'); i.focus(); i.value = ${JSON.stringify(
          word
        )}; i.dispatchEvent(new Event('input', { bubbles: true })); })()`
      ).then(async () => {
        for (let i = 0; i < 40; i++) {
          const open = await pg.ev(
            `(() => { const box = document.getElementById('empty-listbox'); return !box.hidden && box.querySelectorAll('[role=option]').length > 0; })()`
          );
          if (open) return true;
          await pg.ev(
            `(() => { const i = document.getElementById('empty-q'); i.focus(); i.dispatchEvent(new Event('input', { bubbles: true })); })()`
          );
          await sleep(300);
        }
        return false;
      });

    // --- "wordpress core 6.4.2": the filler word falls away, the version stays
    {
      const pg = await open(base + '/?theme=light#environment', { w: 1440, h: 1000 });
      try {
        await waitFor(pg, `!document.getElementById('env-empty').hidden`, 15000);
        const answered = await typeWord(pg, 'wordpress core 6.4.2');
        check('the empty page answers "wordpress core 6.4.2"', answered === true);
        const first = await pg.ev(`document.querySelector('#empty-listbox [role=option]').textContent`);
        check(
          'the filler word falls away and WordPress leads with the version behind its name',
          /^WordPress 6\.4\.2/.test(first),
          String(first).slice(0, 60)
        );
        await pg.key('Enter');
        const joined = await waitFor(pg, `!document.getElementById('env-work').hidden`, 9000);
        const withVersion = await waitFor(
          pg,
          `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); return d.systems.some((s) => s.kind === 'wordpress' && s.version === '6.4.2'); })()`,
          9000
        );
        const sys = await pg.ev(
          `(() => { const d = JSON.parse(localStorage.getItem('cveque-environment')); const s = d.systems.find((x) => x.kind === 'wordpress'); return s ? { name: s.name, version: s.version } : null; })()`
        );
        check(
          'Enter adds WordPress with the version 6.4.2',
          joined && withVersion && !!sys && sys.name === 'WordPress' && sys.version === '6.4.2',
          JSON.stringify(sys)
        );
      } finally {
        pg.close();
      }
    }

    // --- "microsoft project": the exact product leads, not the maker's Windows
    {
      const pg = await open(base + '/?theme=light#environment', { w: 1440, h: 1000 });
      try {
        await waitFor(pg, `!document.getElementById('env-empty').hidden`, 15000);
        const answered = await typeWord(pg, 'microsoft project');
        check('the empty page answers "microsoft project"', answered === true);
        const first = await pg.ev(`document.querySelector('#empty-listbox [role=option]').textContent`);
        check(
          '"microsoft project" leads with Microsoft Office or Microsoft Project, not Windows',
          /^(Microsoft Office|Microsoft Project|Project \(Microsoft\))/.test(first) && !/^Windows/.test(first),
          String(first).slice(0, 60)
        );
      } finally {
        pg.close();
      }
    }
  } finally {
    if (server) server.kill();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
