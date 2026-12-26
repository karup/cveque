// Takes the pictures of the README from a running page, so they show real and
// current data:
//
//   node tools/readme-pictures.mjs https://karup.github.io/cveque/
//
// They land in docs/screens/, light and dark. It needs Chrome, like the
// browser checks. Only the shipped example company and the sample list are
// shown, never anything of the person who runs it.
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { open, sleep } from '../tests/e2e/cdp.mjs';
import { waitFor } from '../tests/e2e/helpers.mjs';

const OUT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'docs', 'screens');
const EXAMPLE = async (pg) => {
  await waitFor(pg, `!document.getElementById('env-empty').hidden`, 20000);
  await pg.ev(`document.getElementById('empty-example').click()`);
  await need(pg, `!!document.querySelector('#env-title .h-answer')`);
};
const VIEWS = {
  latest: { hash: '#latest', ready: (pg) => need(pg, `document.querySelectorAll('.lt-row').length > 3`) },
  environment: { hash: '#environment', h: 1000, ready: EXAMPLE },
  compare: {
    hash: '#environment',
    ready: async (pg) => {
      await EXAMPLE(pg);
      await pg.ev(`location.hash = '#compare'`);
      await sleep(1500);
    },
  },
  list: { hash: '#list', sample: true, ready: (pg) => need(pg, `/All 9 CVEs/.test(document.body.innerText)`) },
};

async function need(pg, expression) {
  if (!(await waitFor(pg, expression, 45000))) throw new Error('The page did not get there: ' + expression);
}

const base = process.argv[2];
if (!base) {
  console.error('usage: node tools/readme-pictures.mjs <address of the page>');
  process.exit(1);
}
await Promise.all(
  Object.entries(VIEWS).map(async ([name, view]) => {
    for (const theme of ['light', 'dark']) {
      const url = new URL(base);
      url.searchParams.set('theme', theme);
      if (view.sample) url.searchParams.set('sample', '');
      url.hash = view.hash;
      const pg = await open(url.href, { w: 1440, h: view.h || 900 });
      try {
        await pg.send('Emulation.setScrollbarsHidden', { hidden: true });
        await view.ready(pg);
        await sleep(1500); // the entrance motion ends
        await pg.shot(path.join(OUT, `${name}-${theme}-1440.webp`));
      } finally {
        pg.close();
      }
    }
  })
);
