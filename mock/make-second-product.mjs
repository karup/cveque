// Adds the second product repo of the mock set, so a repo that is a product
// can stand with its packages read in full (task 104, finding 1): the product
// "vite" (npm:vite) whose repos are vitejs/vite, and one product file row for
// CVE-2026-140097 (fixed in 8.3.7), so the lookup answers for a tag with a
// version. php cannot carry this: its SBOM in mock/repos/services.json holds
// no exact version and the repo check ends without packages, and changing
// that would break part 49.
//
//   node mock/make-second-product.mjs
//
// It edits mock/data.json.gz in place: the environment file gains the product,
// the p/ bucket of npm:vite gains its row, the product list gains its name,
// and index.json gains the new bytes and sha256 of every file it changes (the
// worker verifies each file against the index). Running it twice changes
// nothing the second time.
import { readFileSync, writeFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { gunzipSync, gzipSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';

const HERE = fileURLToPath(new URL('.', import.meta.url));
const TARGET = HERE + 'data.json.gz';

const PRODUCT = {
  id: 'vite',
  name: 'Vite',
  role: 'library',
  cpe: ['npm:vite'],
  repos: ['vitejs/vite'],
  repo_tags: ['v'],
};

// One row: the flaw stands from the beginning up to its fixed version, so a
// tag with a version at or before 8.3.7 is a certain CVE with that repair.
const ROWS = {
  'npm:vite': [
    {
      cve: 'CVE-2026-140097',
      version: '',
      version_update: '',
      start: '',
      start_incl: false,
      end: '8.3.7',
      end_incl: false,
      platform: false,
    },
  ],
};

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const sha1Prefix = (text) => createHash('sha1').update(text).digest('hex').slice(0, 2);

const packed = JSON.parse(gunzipSync(readFileSync(TARGET)).toString('utf8'));
const files = new Map(Object.entries(packed.files).map(([name, b64]) => [name, Buffer.from(b64, 'base64')]));
const index = JSON.parse(files.get('index.json').toString('utf8'));

// The file of one name, edited: the index entry follows the new bytes.
function put(name, bytes) {
  files.set(name, bytes);
  index.files[name] = { bytes: bytes.length, sha256: sha256(bytes) };
}

// --- the environment: the product, when it is not there yet -----------------
const envName = Object.keys(index.files).find((n) => /^environment\.[0-9a-f]+\.json$/.test(n));
if (!envName) throw new Error('the mock set holds no environment file');
const env = JSON.parse(files.get(envName).toString('utf8'));
if (!Array.isArray(env.products)) env.products = [];
if (!env.products.some((p) => p && p.id === PRODUCT.id)) {
  env.products.push(PRODUCT);
  put(envName, Buffer.from(JSON.stringify(env), 'utf8'));
  console.log('the environment file gains the product vite');
}

// --- the product list: the name, when it is not there yet --------------------
const listName = Object.keys(index.files).find((n) => /^products\.[0-9a-f]+\.txt$/.test(n));
if (!listName) throw new Error('the mock set holds no product list');
const list = files.get(listName).toString('utf8');
if (!list.split('\n').some((line) => line.startsWith(PRODUCT.cpe[0] + '\t'))) {
  const added = list.endsWith('\n') ? list : list + '\n';
  put(listName, Buffer.from(added + PRODUCT.cpe[0] + '\t1\n', 'utf8'));
  console.log('the product list gains npm:vite');
}

// --- the product file of npm:vite: its rows, when they are not there yet ----
const bucket = sha1Prefix(PRODUCT.cpe[0]);
const bucketName = Object.keys(index.files).find((n) => n.startsWith('p/' + bucket + '.'));
if (!bucketName) throw new Error('the mock set holds no p/ file of the bucket ' + bucket);
const bucketData = JSON.parse(files.get(bucketName).toString('utf8'));
if (!Array.isArray(bucketData[PRODUCT.cpe[0]])) {
  bucketData[PRODUCT.cpe[0]] = ROWS[PRODUCT.cpe[0]];
  put(bucketName, Buffer.from(JSON.stringify(bucketData), 'utf8'));
  console.log('the product file ' + bucketName + ' gains npm:vite');
}

// --- the count of the products, as the index names it -----------------------
// the count follows the product list, so it moves with the name added above
const listAfter = files.get(listName).toString('utf8');
const named = listAfter.split('\n').filter((line) => line !== '' && line.indexOf('\t') !== -1).length;
if (index.counts && typeof index.counts.products === 'number') {
  index.counts.products = named;
  console.log('the count of the products follows: ' + named);
}

// --- pack it again -----------------------------------------------------------
// the index goes back with its new entries; it does not list itself
files.set('index.json', Buffer.from(JSON.stringify(index), 'utf8'));
const out = {};
for (const [name, bytes] of files) out[name] = bytes.toString('base64');
const packedBytes = gzipSync(Buffer.from(JSON.stringify({ files: out }), 'utf8'), { level: 9 });
writeFileSync(TARGET, packedBytes);
console.log('mock/data.json.gz repacked: ' + packedBytes.length + ' bytes, ' + files.size + ' files');