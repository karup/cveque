// The perf harness: the drawing with 40 systems and the frames per second the
// motion holds. Run it with `node tests/e2e/perf.mjs`; it starts its own dev
// server and closes it again. The synthetic perf expansion of the old mock is
// gone with the server API: the set is the real one now, so the findings come
// from the real products of the drawing.
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { open, sleep } from './cdp.mjs';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const port = 8900 + Math.floor(Math.random() * 90);
const child = spawn(process.execPath, [path.join(REPO, 'dev.mjs'), '--port=' + port, '--mock'], { stdio: 'ignore' });
let up = false;
for (let i = 0; i < 60; i++) {
  try {
    await fetch('http://127.0.0.1:' + port + '/data/index.json');
    up = true;
    break;
  } catch {
    await sleep(120);
  }
}
if (!up) {
  child.kill();
  throw new Error('the dev server did not start on port ' + port);
}

const page = await open('http://127.0.0.1:' + port + '/?theme=light&debug#environment', { w: 1440, h: 900 });
try {
  await page.ev(`document.getElementById('empty-example').click()`);
  for (let i = 0; i < 80; i++) {
    await sleep(150);
    if (await page.ev(`document.querySelectorAll('#map-area .tile').length > 0`)) break;
  }
  await sleep(600);

  // 40 systems: add 25 more, each connected to one of the ones before it
  await page.ev(`(() => {
    const g = window.__cpv.graph;
    const kinds = ['nginx', 'tomcat', 'wordpress', 'postgres', 'waf', 'firewall', 'signin', 'linux', 'backup', 'docker', 'redis', 'mysql', 'gitlab', 'jenkins', 'confluence', 'php', 'log4j'];
    window.__cpv.ctx.setDrawing((d) => {
      let next = d;
      const made = [];
      for (let i = 0; i < 25; i++) {
        const added = g.addSystem(next, kinds[i % kinds.length]);
        const id = added.systems[added.systems.length - 1].id;
        const host = made.length ? made[i % made.length] : next.systems[0].id;
        const linked = g.connect(added, host, id);
        next = linked.drawing || added;
        made.push(id);
      }
      return next;
    }, 'perf drawing');
    return true;
  })()`);
  let findings = 0;
  for (let i = 0; i < 120; i++) {
    await sleep(250);
    findings = await page.ev(`window.__cpv.store.state.findings.length`);
    if (findings > 900) break;
  }
  const tiles = await page.ev(`document.querySelectorAll('#map-area .tile').length`);

  // the frames per second while the motion runs, and any NaN the canvas draws
  await page.ev(`(() => {
    window.__nan = 0;
    const P = CanvasRenderingContext2D.prototype;
    const arc = P.arc;
    const bez = P.bezierCurveTo;
    P.arc = function (...a) { if (a.some((n) => !Number.isFinite(n))) window.__nan++; return arc.apply(this, a); };
    P.bezierCurveTo = function (...a) { if (a.some((n) => !Number.isFinite(n))) window.__nan++; return bez.apply(this, a); };
    return true;
  })()`);
  const fps = await page.ev(`new Promise((resolve) => {
    let frames = 0;
    const t0 = performance.now();
    const tick = () => {
      frames++;
      const dt = performance.now() - t0;
      if (dt < 2000) requestAnimationFrame(tick);
      else resolve({ fps: Math.round((frames / dt) * 1000), frames });
    };
    requestAnimationFrame(tick);
  })`);
  const nan = await page.ev(`window.__nan`);
  console.log('perf: ' + tiles + ' systems, ' + findings + ' findings, ' + fps.fps + ' fps (' + fps.frames + ' frames), NaN draws: ' + nan);
} finally {
  page.close();
  child.kill();
}