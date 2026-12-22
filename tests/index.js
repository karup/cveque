// Node 24 matches positional arguments of `node --test` as globs, so
// `node --test tests/` resolves to the directory itself and runs it as one
// test file. This entry makes that work: it imports every *.test.js in this
// folder, so the suite runs whether it is invoked as `node --test tests/`,
// `node --test` or `node --test "tests/**/*.test.js"`.
import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = fileURLToPath(new URL('.', import.meta.url));
for (const file of readdirSync(here).sort()) {
  if (file.endsWith('.test.js')) {
    await import(pathToFileURL(join(here, file)).href);
  }
}
