// Reading package lists from the files of a repo: pure functions, no DOM, no
// fetch, no dependency. Every reader gives a list of { ecosystem, name,
// version }; the version is the exact one, or null for a range or nothing. The
// ecosystem names are the ones OSV uses.

// The purl type of each ecosystem we read. The repo itself (github),
// githubactions and an unknown type are not here, so they are left out.
const PURL_TYPE = {
  npm: 'npm',
  pypi: 'PyPI',
  golang: 'Go',
  maven: 'Maven',
  gem: 'RubyGems',
  cargo: 'crates.io',
  composer: 'Packagist',
  nuget: 'NuGet',
  pub: 'Pub',
  hex: 'Hex',
};

// A version is exact when it is a concrete version and not a range or a
// wildcard: ">= 1.2", "^4.17", "~> 1.0", "*", "1.2.x" and "" are all ranges.
function isExactVersion(value) {
  if (typeof value !== 'string') return false;
  const text = value.trim();
  if (text === '') return false;
  if (/[><=^~*|!,\s${}]/.test(text)) return false;
  const parts = text.split('.');
  for (let i = 0; i < parts.length; i++) {
    if (parts[i] === '' || /^[xX*]+$/.test(parts[i])) return false;
  }
  return /^[0-9]/.test(text);
}

function exactVersion(value) {
  return isExactVersion(value) ? value.trim() : null;
}

// PyPI names compare as PEP 503 says: runs of -_. are one -, case does not
// matter. "Foo_Bar" and "foo-bar" are the same name.
function pep503(name) {
  return String(name).toLowerCase().replace(/[-_.]+/g, '-');
}

function entry(ecosystem, name, version) {
  return { ecosystem, name, version };
}

function stripBom(text) {
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

// A file that is not blank must hold a mark of its kind, or it is unreadable
// (a yarn.lock that is an HTML error page must not look like a clean repo).
function requireMark(text, marks) {
  if (text.trim() === '') return;
  for (let i = 0; i < marks.length; i++) {
    if (text.indexOf(marks[i]) !== -1) return;
  }
  throw new Error('not of this kind');
}

// the SBOM and the purl

function purlDecode(segment) {
  try {
    return decodeURIComponent(segment);
  } catch {
    return segment; // a broken escape is left as it is
  }
}

// Read one purl into { ecosystem, name, version }, or null when the type is not
// one we read. The name and the version are percent encoded.
function parsePurl(locator) {
  if (typeof locator !== 'string' || locator.slice(0, 4) !== 'pkg:') return null;
  let rest = locator.slice(4);
  const hash = rest.indexOf('#');
  if (hash !== -1) rest = rest.slice(0, hash);
  const query = rest.indexOf('?');
  if (query !== -1) rest = rest.slice(0, query);
  const typeEnd = rest.indexOf('/');
  if (typeEnd === -1) return null;
  const ecosystem = PURL_TYPE[rest.slice(0, typeEnd).toLowerCase()];
  if (!ecosystem) return null;
  let remainder = rest.slice(typeEnd + 1);
  let version = null;
  const at = remainder.lastIndexOf('@');
  if (at !== -1) {
    version = remainder.slice(at + 1);
    remainder = remainder.slice(0, at);
    if (version === '') version = null;
  }
  const name = purlDecode(remainder);
  if (name === '') return null;
  if (version !== null) version = purlDecode(version);
  // a Go version is written with a leading v: pkg:golang/...@v1.2.3 is 1.2.3
  if (ecosystem === 'Go' && typeof version === 'string' && version.charAt(0) === 'v') {
    version = version.slice(1);
  }
  // a Maven name is group:artifact, and the purl writes group/artifact
  if (ecosystem === 'Maven') return { ecosystem, name: name.split('/').join(':'), version: exactVersion(version) };
  return { ecosystem, name, version: exactVersion(version) };
}

// GitHub's SBOM answer: { sbom: { packages: [...] } }. The purl gives the
// ecosystem, the name and the version; a versionInfo that is a range gives no
// version. The repo itself, githubactions and unknown types are counted as
// skipped.
export function fromSbom(json) {
  const packages = [];
  let skipped = 0;
  try {
    let root = json;
    if (typeof root === 'string') root = JSON.parse(root);
    if (!root || typeof root !== 'object') return { packages, skipped };
    const list = root.sbom && Array.isArray(root.sbom.packages) ? root.sbom.packages : null;
    if (!list) return { packages, skipped };
    for (let i = 0; i < list.length; i++) {
      const item = list[i];
      if (!item || typeof item !== 'object') {
        skipped++;
        continue;
      }
      const refs = Array.isArray(item.externalRefs) ? item.externalRefs : [];
      let parsed = null;
      for (let j = 0; j < refs.length; j++) {
        const ref = refs[j];
        if (
          ref &&
          typeof ref.referenceType === 'string' &&
          ref.referenceType.toLowerCase() === 'purl' &&
          typeof ref.referenceLocator === 'string'
        ) {
          parsed = parsePurl(ref.referenceLocator);
          if (parsed) break;
        }
      }
      if (!parsed) {
        skipped++;
        continue;
      }
      let version = parsed.version;
      if (version === null && typeof item.versionInfo === 'string') {
        version = exactVersion(item.versionInfo);
      }
      packages.push(entry(parsed.ecosystem, parsed.name, version));
    }
  } catch {
    // a broken SBOM gives what was read before it broke
  }
  return { packages, skipped };
}

// which files we read: one table from the file name to the reader

const READERS = {
  'package-lock.json': readNpmLock,
  'npm-shrinkwrap.json': readNpmLock,
  'yarn.lock': readYarnLock,
  'pnpm-lock.yaml': readPnpmLock,
  'poetry.lock': readPoetryUv,
  'uv.lock': readPoetryUv,
  'pipfile.lock': readPipfileLock,
  'go.mod': readGoMod,
  'cargo.lock': readCargoLock,
  'composer.lock': readComposerLock,
  'gemfile.lock': readGemfileLock,
  'packages.lock.json': readPackagesLockJson,
  'pom.xml': readPomXml,
  'package.json': readPackageJson,
  'pyproject.toml': readPyproject,
};

const SKIP_DIRS = ['node_modules', 'vendor', 'bower_components', 'testdata', 'fixtures', '__fixtures__'];

// The package lists a repo can hold that the page does not read, by the file
// name in lower case: the label the note names, and the ecosystem of OSV the
// list holds, or null when no ecosystem is read for it. The readers above
// stay as they are; this table only names what was not read (task 108).
const UNREAD_LISTS = {
  'mix.lock': { label: 'Elixir', ecosystem: 'Hex' },
  'rebar.lock': { label: 'Erlang', ecosystem: 'Hex' },
  'pubspec.lock': { label: 'Dart', ecosystem: 'Pub' },
  'pom.xml': { label: 'Java', ecosystem: 'Maven' },
  'build.gradle': { label: 'Java', ecosystem: 'Maven' },
  'build.gradle.kts': { label: 'Java', ecosystem: 'Maven' },
  'gradle.lockfile': { label: 'Java', ecosystem: 'Maven' },
  'package.resolved': { label: 'Swift', ecosystem: null },
  'podfile.lock': { label: 'CocoaPods', ecosystem: null },
  'packages.config': { label: '.NET', ecosystem: 'NuGet' },
  'directory.packages.props': { label: '.NET', ecosystem: 'NuGet' },
  'bun.lock': { label: 'JavaScript', ecosystem: 'npm' },
  'bun.lockb': { label: 'JavaScript', ecosystem: 'npm' },
  'deno.lock': { label: 'JavaScript', ecosystem: 'npm' },
  'pdm.lock': { label: 'Python', ecosystem: 'PyPI' },
  'environment.yml': { label: 'Python', ecosystem: 'PyPI' },
  'conan.lock': { label: 'C++', ecosystem: null },
  'conanfile.txt': { label: 'C++', ecosystem: null },
  'conanfile.py': { label: 'C++', ecosystem: null },
  'vcpkg.json': { label: 'C++', ecosystem: null },
  'renv.lock': { label: 'R', ecosystem: null },
  'cabal.project.freeze': { label: 'Haskell', ecosystem: null },
  'stack.yaml.lock': { label: 'Haskell', ecosystem: null },
  'cpanfile': { label: 'Perl', ecosystem: null },
  'cpanfile.snapshot': { label: 'Perl', ecosystem: null },
  'manifest.toml': { label: 'Julia', ecosystem: null }, // only with a project.toml in the same folder
  'gems.locked': { label: 'Ruby', ecosystem: 'RubyGems' },
};

// The extensions of the .NET project files, next to the table.
const UNREAD_EXTENSIONS = ['.csproj', '.fsproj', '.vbproj'];

// Folders that never count for the table, on top of SKIP_DIRS: an example
// project is not what the repo runs. Only for this table; the readers stay.
const UNREAD_SKIP_DIRS = [
  'test',
  'tests',
  'example',
  'examples',
  'docs',
  'e2e',
  'benchmark',
  'benchmarks',
  'template',
  'templates',
];

// The mark of the note, so the page can tell it from the other notes.
export const UNREAD_NOTE_MARK = 'Not read: ';

function splitPath(path) {
  const norm = String(path).replace(/\\/g, '/');
  const parts = norm.split('/');
  return { file: parts[parts.length - 1], dirs: parts.slice(0, -1) };
}

function readerFor(path) {
  const { file, dirs } = splitPath(path);
  const lower = file.toLowerCase();
  if (Object.prototype.hasOwnProperty.call(READERS, lower)) return READERS[lower];
  // requirements*.txt, and any .txt inside a requirements/ folder
  if (/^requirements.*\.txt$/.test(lower) || (dirs.indexOf('requirements') !== -1 && /\.txt$/.test(lower))) {
    return readRequirements;
  }
  return null;
}

// Is this path a file we read? Nothing inside node_modules/, vendor/,
// bower_components/, testdata/, fixtures/ or __fixtures__/ counts.
export function isPackageFile(path) {
  if (typeof path !== 'string' || path === '') return false;
  const { dirs } = splitPath(path);
  for (let i = 0; i < dirs.length; i++) {
    if (SKIP_DIRS.indexOf(dirs[i].toLowerCase()) !== -1) return false;
  }
  return readerFor(path) !== null;
}

// Read the text by the file name. A good file gives { packages }; a broken or
// wrong-kind file gives { error: 'unreadable' }. Never throws.
export function readPackageFile(path, text) {
  const reader = typeof path === 'string' ? readerFor(path) : null;
  if (!reader) return { error: 'unreadable' };
  try {
    const packages = reader(String(text));
    for (let i = 0; i < packages.length; i++) packages[i].file = path;
    return { packages };
  } catch {
    return { error: 'unreadable' };
  }
}

// package-lock.json and npm-shrinkwrap.json (npm)

// A version like "npm:real@1.2.3" is the package real 1.2.3.
function npmAlias(version) {
  if (typeof version !== 'string' || version.slice(0, 4) !== 'npm:') return null;
  const rest = version.slice(4);
  const at = rest.lastIndexOf('@');
  if (at <= 0) return null;
  return { name: rest.slice(0, at), version: rest.slice(at + 1) };
}

// The flat "packages" map of lockfileVersion 2 and 3. The name is everything
// after the LAST "node_modules/"; a key without it is a workspace folder of the
// repo and is left out, as is the root entry and a link.
function readNpmPackages(packages) {
  const out = [];
  const keys = Object.keys(packages);
  for (let i = 0; i < keys.length; i++) {
    const key = keys[i];
    const nm = key.lastIndexOf('node_modules/');
    if (nm === -1) continue; // a workspace folder of the repo itself
    const item = packages[key];
    if (!item || typeof item !== 'object' || item.link === true) continue;
    let name = typeof item.name === 'string' && item.name !== '' ? item.name : key.slice(nm + 13);
    let version = typeof item.version === 'string' ? item.version : null;
    const alias = npmAlias(version);
    if (alias) {
      name = alias.name;
      version = alias.version;
    }
    if (name === '') continue;
    out.push(entry('npm', name, exactVersion(version)));
  }
  return out;
}

// The nested "dependencies" tree of lockfileVersion 1.
function readNpmTree(deps, out) {
  const keys = Object.keys(deps);
  for (let i = 0; i < keys.length; i++) {
    const item = deps[keys[i]];
    if (!item || typeof item !== 'object' || item.link === true) continue;
    let name = keys[i];
    let version = typeof item.version === 'string' ? item.version : null;
    const alias = npmAlias(version);
    if (alias) {
      name = alias.name;
      version = alias.version;
    }
    out.push(entry('npm', name, exactVersion(version)));
    if (item.dependencies && typeof item.dependencies === 'object') readNpmTree(item.dependencies, out);
  }
}

// A dependency on a folder of the repo itself, or on a file: no package.
const LOCAL_NPM = /^(link|portal|file|workspace):/;

function readNpmLock(text) {
  const root = jsonObject(text);
  if (root === null) throw new Error('not an object');
  if (root.packages && typeof root.packages === 'object') return readNpmPackages(root.packages);
  if (root.dependencies && typeof root.dependencies === 'object') {
    const out = [];
    readNpmTree(root.dependencies, out);
    return out;
  }
  return [];
}

// yarn.lock (npm)

// The packages of one yarn key: "a@^1, b@npm:^2", with quotes around the whole
// key or around each part. A name ends at the first @ after position 0, so
// "typescript@patch:typescript@npm%3A^5" is typescript, and an alias like
// "short@npm:real@^4" is the package real. A folder of the repo is left out.
function yarnNames(key) {
  const names = [];
  const parts = key.replace(/"/g, '').split(',');
  for (let i = 0; i < parts.length; i++) {
    const text = parts[i].trim();
    const at = text.indexOf('@', 1);
    if (at === -1) continue;
    const range = text.slice(at + 1);
    if (LOCAL_NPM.test(range)) continue;
    const alias = npmAlias(range);
    const name = alias ? alias.name : text.slice(0, at);
    if (names.indexOf(name) === -1) names.push(name);
  }
  return names;
}

function readYarnLock(text) {
  const source = stripBom(String(text));
  requireMark(source, ['# yarn lockfile', '__metadata:']);
  const lines = source.split(/\r\n|\n|\r/);
  const out = [];
  let current = null;
  const flush = () => {
    if (current && current.names.length > 0) {
      const version = exactVersion(current.version);
      for (let i = 0; i < current.names.length; i++) out.push(entry('npm', current.names[i], version));
    }
    current = null;
  };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line === '') continue;
    const trimmed = line.trim();
    if (trimmed.charAt(0) === '#') continue;
    const indent = line.length - line.trimStart().length;
    if (indent === 0) {
      flush();
      if (trimmed.endsWith(':')) {
        current = { names: yarnNames(trimmed.slice(0, -1)), version: null };
      }
    } else if (current) {
      let version = null;
      const classic = /^version\s+"([^"]*)"/.exec(trimmed);
      if (classic) version = classic[1];
      else {
        const yaml = /^version\s*:\s*(.*)$/.exec(trimmed);
        if (yaml) version = yaml[1].trim().replace(/^["']|["']$/g, '');
      }
      if (version !== null) current.version = version;
    }
  }
  flush();
  return out;
}

// pnpm-lock.yaml (npm)

// A pnpm key names a package: "a@1.0.0", "/a@1.0.0(peer)", or in older files
// "/a/1.0.0" and "/a/1.0.0_peer@2.0.0". The key is cut at its FIRST "(", for
// the peer brackets stand inside brackets.
function pnpmKeyNameVersion(key) {
  let text = key.trim().replace(/^['"]|['"]$/g, '');
  const open = text.indexOf('(');
  if (open !== -1) text = text.slice(0, open);
  const old = /^\/((?:@[^/@]+\/)?[^/@]+)\/([^/_]+)/.exec(text);
  if (old) return { name: old[1], version: exactVersion(old[2]) };
  if (text.charAt(0) === '/') text = text.slice(1);
  const at = text.lastIndexOf('@');
  if (at <= 0) return null;
  return { name: text.slice(0, at), version: exactVersion(text.slice(at + 1)) };
}

// Below the lines "packages:" and "snapshots:" the keys with exactly two spaces
// in front, up to the next line without a space in front.
function readPnpmLock(text) {
  const source = stripBom(String(text));
  requireMark(source, ['lockfileVersion']);
  const lines = source.split(/\r\n|\n|\r/);
  const out = [];
  let inSection = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line === '') continue;
    const indent = line.length - line.trimStart().length;
    if (indent === 0) {
      const trimmed = line.trim();
      inSection = trimmed === 'packages:' || trimmed === 'snapshots:';
      continue;
    }
    if (!inSection || indent !== 2) continue;
    const trimmed = line.trim();
    if (!trimmed.endsWith(':')) continue;
    const parsed = pnpmKeyNameVersion(trimmed.slice(0, -1));
    if (parsed) out.push(entry('npm', parsed.name, parsed.version));
  }
  return out;
}

// requirements files and pyproject.toml (PyPI)

// One requirement line. After the name only the end or one of "<>=!~[(@,"
// may follow, or an option, so "git+https://...", "https://x.whl" and a line
// of plain text are no name. An exact version comes only from == or ===.
function parseRequirementLine(line) {
  // a comment starts the line or follows a space; a marker follows a ";"
  const text = line.replace(/(^|\s)#.*$/, '').split(';')[0].trim();
  const parts = /^([A-Za-z0-9][A-Za-z0-9._-]*)\s*($|--|[<>=!~[(@,].*$)/.exec(text);
  if (!parts) return null;
  const exact = /===?\s*([0-9][^,\s)]*)/.exec(parts[2]);
  return { name: pep503(parts[1]), version: exact ? exactVersion(exact[1]) : null };
}

function readRequirements(text) {
  const rawLines = stripBom(String(text)).split(/\r\n|\n|\r/);
  const out = [];
  let buffer = '';
  const take = (line) => {
    const parsed = parseRequirementLine(line);
    if (parsed) out.push(entry('PyPI', parsed.name, parsed.version));
  };
  for (let i = 0; i < rawLines.length; i++) {
    let line = rawLines[i];
    if (buffer !== '') line = buffer + line;
    const trimmedEnd = line.replace(/\s+$/, '');
    if (trimmedEnd.endsWith('\\')) {
      buffer = trimmedEnd.slice(0, -1); // a line end "\" continues
      continue;
    }
    buffer = '';
    take(trimmedEnd);
  }
  if (buffer !== '') take(buffer);
  return out;
}

// pyproject.toml: the quoted texts of the list "dependencies = [ ... ]" in the
// section [project], on one line or on many. A bracket inside a quoted text
// ("celery[redis]") does not close the list; a comment is not part of it.
function readPyproject(text) {
  const lines = stripBom(String(text)).split(/\r\n|\n|\r/);
  const out = [];
  let inProject = false;
  let inDeps = false;
  for (let i = 0; i < lines.length; i++) {
    let line = lines[i].trim();
    if (!inDeps) {
      if (line.startsWith('[')) inProject = line.replace(/\s*#.*$/, '') === '[project]';
      const open = inProject ? /^dependencies\s*=\s*\[/.exec(line) : null;
      if (!open) continue;
      inDeps = true;
      line = line.slice(open[0].length);
    }
    const pieces = line.match(/"[^"]*"|'[^']*'|\]|#/g) || [];
    for (let j = 0; j < pieces.length && inDeps && pieces[j] !== '#'; j++) {
      if (pieces[j] === ']') inDeps = false;
      else {
        const parsed = parseRequirementLine(pieces[j].slice(1, -1));
        if (parsed) out.push(entry('PyPI', parsed.name, parsed.version));
      }
    }
  }
  return out;
}

// poetry.lock, uv.lock, Cargo.lock

// A block starts at the line "[[package]]" and ends at the next line that
// starts with "["; only name, version and source at the start of a line count.
function tomlBlocks(text, sectionNames) {
  const lines = stripBom(String(text)).split(/\r\n|\n|\r/);
  const blocks = [];
  let current = null;
  let inWanted = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    if (trimmed.startsWith('[')) {
      if (current) blocks.push(current);
      current = null;
      inWanted = false;
      for (let n = 0; n < sectionNames.length; n++) {
        if (trimmed === '[[' + sectionNames[n] + ']]') inWanted = true;
      }
      if (inWanted) current = Object.create(null);
      continue;
    }
    if (!current) continue;
    const nameMatch = /^name\s*=\s*"([^"]*)"/.exec(trimmed);
    if (nameMatch) current.name = nameMatch[1];
    const versionMatch = /^version\s*=\s*"([^"]*)"/.exec(trimmed);
    if (versionMatch) current.version = versionMatch[1];
    const sourceMatch = /^source\s*=\s*(.*)$/.exec(trimmed);
    if (sourceMatch) current.source = sourceMatch[1];
  }
  if (current) blocks.push(current);
  return blocks;
}

// poetry.lock and uv.lock: a package with source = { editable } or { virtual }
// is left out.
function readPoetryUv(text) {
  const source = stripBom(String(text));
  requireMark(source, ['[[package]]', 'version =']);
  const blocks = tomlBlocks(source, ['package', 'distribution']);
  const out = [];
  for (let i = 0; i < blocks.length; i++) {
    const item = blocks[i];
    const source2 = item.source;
    if (typeof source2 === 'string' && (source2.indexOf('editable') !== -1 || source2.indexOf('virtual') !== -1)) {
      continue;
    }
    if (typeof item.name !== 'string' || item.name === '') continue;
    out.push(entry('PyPI', pep503(item.name), exactVersion(item.version)));
  }
  return out;
}

// Cargo.lock: only the entries with a registry source are packages.
function readCargoLock(text) {
  const source = stripBom(String(text));
  requireMark(source, ['[[package]]', 'version =']);
  const blocks = tomlBlocks(source, ['package']);
  const out = [];
  for (let i = 0; i < blocks.length; i++) {
    const item = blocks[i];
    if (typeof item.source !== 'string' || item.source === '') continue; // no registry
    if (typeof item.name !== 'string' || item.name === '') continue;
    out.push(entry('crates.io', item.name, exactVersion(item.version)));
  }
  return out;
}

// Pipfile.lock, composer.lock, packages.lock.json, package.json

// Pipfile.lock: the "default" and "develop" sections. A version is stored as
// "==x.y.z", so the leading == is dropped.
function readPipfileLock(text) {
  const root = jsonObject(text);
  if (root === null) throw new Error('not an object');
  const out = [];
  const sections = ['default', 'develop'];
  for (let s = 0; s < sections.length; s++) {
    const section = root[sections[s]];
    if (!section || typeof section !== 'object') continue;
    const keys = Object.keys(section);
    for (let i = 0; i < keys.length; i++) {
      const item = section[keys[i]];
      let version = null;
      if (typeof item === 'string') version = item;
      else if (item && typeof item === 'object' && typeof item.version === 'string') version = item.version;
      if (typeof version === 'string') version = version.replace(/^===?\s*/, '');
      out.push(entry('PyPI', pep503(keys[i]), exactVersion(version)));
    }
  }
  return out;
}

// composer.lock: both the "packages" and the "packages-dev" lists, a version
// without a leading v.
function readComposerLock(text) {
  const root = jsonObject(text);
  if (root === null) throw new Error('not an object');
  const out = [];
  const lists = ['packages', 'packages-dev'];
  for (let l = 0; l < lists.length; l++) {
    const list = root[lists[l]];
    if (!Array.isArray(list)) continue;
    for (let i = 0; i < list.length; i++) {
      const item = list[i];
      if (!item || typeof item !== 'object') continue;
      if (typeof item.name !== 'string' || item.name === '') continue;
      let version = typeof item.version === 'string' ? item.version : null;
      if (typeof version === 'string' && version.charAt(0) === 'v') version = version.slice(1);
      out.push(entry('Packagist', item.name, exactVersion(version)));
    }
  }
  return out;
}

// packages.lock.json: the dependencies of each target framework; an entry with
// "type": "Project" is left out.
function readPackagesLockJson(text) {
  const root = jsonObject(text);
  if (root === null) throw new Error('not an object');
  const out = [];
  const frameworks = root.dependencies && typeof root.dependencies === 'object' ? root.dependencies : root.targets;
  if (!frameworks || typeof frameworks !== 'object') return out;
  const frameworkKeys = Object.keys(frameworks);
  for (let f = 0; f < frameworkKeys.length; f++) {
    const deps = frameworks[frameworkKeys[f]];
    if (!deps || typeof deps !== 'object') continue;
    const depKeys = Object.keys(deps);
    for (let i = 0; i < depKeys.length; i++) {
      const value = deps[depKeys[i]];
      if (value && typeof value === 'object' && value.type === 'Project') continue;
      let version = null;
      if (value && typeof value === 'object') {
        if (typeof value.resolved === 'string' && value.resolved !== '') version = value.resolved;
        else if (typeof value.requested === 'string' && value.requested !== '') version = value.requested;
      }
      out.push(entry('NuGet', depKeys[i], exactVersion(version)));
    }
  }
  return out;
}

// package.json: the dependency names; a version only where one is pinned
// ("1.2.3"), never from a range. A folder of the repo itself is left out.
function readPackageJson(text) {
  const root = jsonObject(text);
  if (root === null) throw new Error('not an object');
  const out = [];
  const sections = ['dependencies', 'devDependencies', 'optionalDependencies'];
  for (let s = 0; s < sections.length; s++) {
    const deps = root[sections[s]];
    if (!deps || typeof deps !== 'object') continue;
    const keys = Object.keys(deps);
    for (let i = 0; i < keys.length; i++) {
      const range = typeof deps[keys[i]] === 'string' ? deps[keys[i]] : '';
      if (LOCAL_NPM.test(range)) continue;
      const alias = npmAlias(range);
      out.push(entry('npm', alias ? alias.name : keys[i], exactVersion(alias ? alias.version : range)));
    }
  }
  return out;
}

// go.mod (Go)

function isLocalGoPath(name) {
  return name.startsWith('./') || name.startsWith('../') || name.startsWith('/') || /^[A-Za-z]:[\\/]/.test(name);
}

function stripGoV(v) {
  return typeof v === 'string' && v.charAt(0) === 'v' ? v.slice(1) : v;
}

function readGoMod(text) {
  const source = stripBom(String(text));
  const lines = source.split(/\r\n|\n|\r/);
  // a go.mod holds a line "module ..."; without it a non-blank file is unreadable
  if (source.trim() !== '' && !lines.some((l) => l.trim().startsWith('module '))) {
    throw new Error('not a go.mod');
  }
  const requires = new Map();
  const replaces = new Map();
  let inRequire = false;
  let inReplace = false;
  for (let i = 0; i < lines.length; i++) {
    let line = lines[i];
    const comment = line.indexOf('//');
    if (comment !== -1) line = line.slice(0, comment);
    const trimmed = line.trim();
    if (trimmed === '') continue;
    if (trimmed.startsWith('require (')) {
      inRequire = true;
      continue;
    }
    if (trimmed.startsWith('replace (')) {
      inReplace = true;
      continue;
    }
    if (trimmed === ')') {
      inRequire = false;
      inReplace = false;
      continue;
    }
    if (inRequire) addGoRequire(trimmed, requires);
    else if (inReplace) addGoReplace(trimmed, replaces);
    else if (trimmed.startsWith('require ')) addGoRequire(trimmed.slice(8), requires);
    else if (trimmed.startsWith('replace ')) addGoReplace(trimmed.slice(8), replaces);
  }
  const out = [];
  for (const [name, version] of requires) {
    const repl = replaces.get(name);
    if (repl && (repl.only === undefined || repl.only === version)) {
      if (repl.name === null) continue; // a local path: left out
      out.push(entry('Go', repl.name, exactVersion(stripGoV(repl.version))));
      continue;
    }
    out.push(entry('Go', name, exactVersion(stripGoV(version))));
  }
  return out;
}

function addGoRequire(text, requires) {
  const parts = text.split(/\s+/);
  if (parts.length < 2 || parts[0] === '' || parts[1] === '') return;
  requires.set(parts[0], parts[1]);
}

// "old [v1] => new v2" replaces; "old => ../path" is a local path and is left
// out (its name is null). With v1 only that version is replaced.
function addGoReplace(text, replaces) {
  const arrow = text.indexOf('=>');
  if (arrow === -1) return;
  const left = text.slice(0, arrow).trim().split(/\s+/);
  const right = text.slice(arrow + 2).trim().split(/\s+/);
  const oldName = left[0];
  if (!oldName) return;
  const newName = right[0];
  if (newName === undefined || newName === '' || isLocalGoPath(newName)) {
    replaces.set(oldName, { name: null, version: null, only: left[1] });
    return;
  }
  replaces.set(oldName, { name: newName, version: right.length > 1 ? right[1] : null, only: left[1] });
}

// Gemfile.lock (RubyGems)

// The four-space entries below the specs: of the GEM section. A gem version
// holds no "-", the rest is the platform: "ffi (1.17.1-x86_64-linux-gnu)" is
// 1.17.1.
function readGemfileLock(text) {
  const source = stripBom(String(text));
  const lines = source.split(/\r\n|\n|\r/);
  // a Gemfile.lock holds a section line GEM, PATH, GIT or PLATFORMS
  if (
    source.trim() !== '' &&
    !lines.some((l) => {
      const t = l.trim();
      return t === 'GEM' || t === 'PATH' || t === 'GIT' || t === 'PLATFORMS';
    })
  ) {
    throw new Error('not a Gemfile.lock');
  }
  const out = [];
  let inGem = false;
  let inSpecs = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    if (trimmed === '') continue;
    const indent = line.length - line.trimStart().length;
    if (indent === 0) {
      inGem = trimmed === 'GEM';
      inSpecs = false;
      continue;
    }
    if (!inGem) continue;
    if (indent === 2) {
      inSpecs = trimmed === 'specs:';
      continue;
    }
    if (!inSpecs || indent !== 4) continue;
    const match = /^([A-Za-z0-9._-]+)\s+\(([^)]+)\)$/.exec(trimmed);
    if (!match) continue;
    let version = match[2].trim();
    const dash = version.indexOf('-');
    if (dash !== -1) version = version.slice(0, dash); // the rest is the platform
    out.push(entry('RubyGems', match[1], exactVersion(version)));
  }
  return out;
}

// pom.xml (Maven)

// Cut the XML comments out, walking with indexOf so an unterminated "<!--" does
// not run away.
function stripXmlComments(source) {
  let out = '';
  let i = 0;
  while (i < source.length) {
    const open = source.indexOf('<!--', i);
    if (open === -1) {
      out += source.slice(i);
      break;
    }
    out += source.slice(i, open);
    const close = source.indexOf('-->', open + 4);
    if (close === -1) break; // an unterminated comment runs to the end
    i = close + 3;
  }
  return out;
}

// The value of <tag>value</tag> inside a slice, or null.
function firstTagValue(slice, tag) {
  const open = slice.indexOf('<' + tag + '>');
  if (open === -1) return null;
  const close = slice.indexOf('</' + tag + '>', open);
  if (close === -1) return null;
  return slice.slice(open + tag.length + 2, close).trim();
}

// The <tag>value</tag> pairs of a slice, into a null-prototype map.
function readTagPairs(slice, map) {
  let i = 0;
  while (i < slice.length) {
    const open = slice.indexOf('<', i);
    if (open === -1) break;
    const gt = slice.indexOf('>', open);
    if (gt === -1) break;
    const tag = slice.slice(open + 1, gt);
    if (tag === '' || tag.charAt(0) === '/' || tag.charAt(0) === '!' || tag.charAt(0) === '?') {
      i = gt + 1;
      continue;
    }
    const close = slice.indexOf('</' + tag + '>', gt);
    if (close === -1) break;
    map[tag] = slice.slice(gt + 1, close).trim();
    i = close + tag.length + 3;
  }
}

// Resolve a pom value: a literal, ${project.version}, ${project.groupId},
// ${project.artifactId}, or ${x} from properties. A property may name another
// property, followed at most 5 times. An unknown property is "".
function resolvePomProp(value, properties, project) {
  let current = value;
  for (let depth = 0; depth <= 5; depth++) {
    const m = /^\$\{([^}]+)\}$/.exec(current);
    if (!m) return current;
    const prop = m[1];
    if (prop === 'project.version') return project.version === null ? '' : project.version;
    if (prop === 'project.groupId') return project.groupId === null ? '' : project.groupId;
    if (prop === 'project.artifactId') return project.artifactId === null ? '' : project.artifactId;
    if (!Object.prototype.hasOwnProperty.call(properties, prop)) return '';
    current = properties[prop];
  }
  return '';
}

// The value of a header <tag>, the first one outside <parent>, <dependencies>,
// <dependencyManagement>, <build> and <profiles>. This is the project's own
// version, groupId or artifactId.
function findHeaderTag(clean, tag) {
  let i = 0;
  const parentOpen = clean.indexOf('<parent>');
  if (parentOpen !== -1) {
    const parentClose = clean.indexOf('</parent>', parentOpen);
    if (parentClose !== -1) i = parentClose + 8;
  }
  let bodyEnd = clean.length;
  const bodyTags = ['<dependencies>', '<dependencyManagement>', '<build>', '<profiles>'];
  for (let t = 0; t < bodyTags.length; t++) {
    const p = clean.indexOf(bodyTags[t], i);
    if (p !== -1 && p < bodyEnd) bodyEnd = p;
  }
  const open = clean.indexOf('<' + tag + '>', i);
  if (open === -1 || open >= bodyEnd) return null;
  const close = clean.indexOf('</' + tag + '>', open);
  if (close === -1 || close >= bodyEnd) return null;
  return clean.slice(open + tag.length + 2, close).trim();
}

// The <dependency> blocks of a slice, each with its own groupId, artifactId and
// version. The ids inside <exclusions> are never the dependency's.
function readDependencyBlocks(slice) {
  const blocks = [];
  let i = 0;
  while (i < slice.length) {
    const open = slice.indexOf('<dependency>', i);
    if (open === -1) break;
    const close = slice.indexOf('</dependency>', open);
    if (close === -1) break; // no more complete blocks
    let body = slice.slice(open + 12, close);
    const excl = body.indexOf('<exclusions>');
    if (excl !== -1) {
      const end = body.indexOf('</exclusions>', excl);
      body = body.slice(0, excl) + (end === -1 ? '' : body.slice(end + 13));
    }
    blocks.push({
      groupId: firstTagValue(body, 'groupId'),
      artifactId: firstTagValue(body, 'artifactId'),
      version: firstTagValue(body, 'version'),
    });
    i = close + 13;
  }
  return blocks;
}

function readPomXml(text) {
  const source = stripBom(String(text));
  if (source.trim() === '') return [];
  if (source.indexOf('<project') === -1) throw new Error('not a pom');
  const clean = stripXmlComments(source);

  const properties = Object.create(null);
  const propsOpen = clean.indexOf('<properties>');
  if (propsOpen !== -1) {
    const propsClose = clean.indexOf('</properties>', propsOpen);
    if (propsClose !== -1) readTagPairs(clean.slice(propsOpen + 12, propsClose), properties);
  }

  // the project's own header values, and the parent's for what the project
  // does not hold itself
  const project = {
    version: findHeaderTag(clean, 'version'),
    groupId: findHeaderTag(clean, 'groupId'),
    artifactId: findHeaderTag(clean, 'artifactId'),
  };
  const parentOpen = clean.indexOf('<parent>');
  if (parentOpen !== -1) {
    const parentClose = clean.indexOf('</parent>', parentOpen);
    if (parentClose !== -1) {
      const ps = clean.slice(parentOpen, parentClose);
      if (project.version === null) project.version = firstTagValue(ps, 'version');
      if (project.groupId === null) project.groupId = firstTagValue(ps, 'groupId');
    }
  }

  // the dependencyManagement of the same file gives the versions
  const managed = Object.create(null);
  const dmOpen = clean.indexOf('<dependencyManagement>');
  if (dmOpen !== -1) {
    const dmClose = clean.indexOf('</dependencyManagement>', dmOpen);
    if (dmClose !== -1) {
      const dmBlocks = readDependencyBlocks(clean.slice(dmOpen + 20, dmClose));
      for (let i = 0; i < dmBlocks.length; i++) {
        const b = dmBlocks[i];
        if (b.groupId && b.artifactId) {
          const id = resolvePomProp(b.groupId, properties, project) + ':' + resolvePomProp(b.artifactId, properties, project);
          managed[id] = b.version;
        }
      }
    }
  }

  // every dependency block of the file, listed once; a versionless one takes
  // its version from the dependencyManagement
  const blocks = readDependencyBlocks(clean);
  const out = [];
  const seen = Object.create(null);
  for (let i = 0; i < blocks.length; i++) {
    const dep = blocks[i];
    if (!dep.groupId || !dep.artifactId) continue;
    const groupId = resolvePomProp(dep.groupId, properties, project);
    const artifactId = resolvePomProp(dep.artifactId, properties, project);
    if (groupId === '' || artifactId === '') continue;
    const id = groupId + ':' + artifactId;
    let version = dep.version;
    if ((version === null || version === '') && Object.prototype.hasOwnProperty.call(managed, id)) {
      version = managed[id];
    }
    let resolved = null;
    if (version !== null && version !== '') {
      const r = resolvePomProp(version, properties, project);
      resolved = r === '' ? null : exactVersion(r);
    }
    if (Object.prototype.hasOwnProperty.call(seen, id)) continue; // listed once
    seen[id] = true;
    out.push(entry('Maven', id, resolved));
  }
  return out;
}

// a small JSON object reader

// The object of a JSON file, or null when it is not a plain object. An empty
// file is valid but holds nothing, so it reads as an empty object.
function jsonObject(text) {
  const raw = stripBom(String(text));
  if (raw.trim() === '') return Object.create(null);
  const value = JSON.parse(raw);
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  return value;
}

// merging

function isManifestFile(file) {
  if (typeof file !== 'string') return false;
  const { file: name } = splitPath(file);
  const lower = name.toLowerCase();
  return lower === 'package.json' || lower === 'pyproject.toml';
}

function dirOf(path) {
  const norm = String(path).replace(/\\/g, '/');
  const idx = norm.lastIndexOf('/');
  return idx === -1 ? '' : norm.slice(0, idx);
}

// Is the lock file in the same folder as the manifest, or in a folder above it?
function isLockAboveOrSame(lockPath, manifestPath) {
  const lockDir = dirOf(lockPath);
  const manifestDir = dirOf(manifestPath);
  if (lockDir === manifestDir) return true;
  if (lockDir === '') return true;
  return manifestDir.startsWith(lockDir + '/');
}

// Merge lists of packages: the same ecosystem, name and version once, with the
// files they came in. A name from a package.json or a pyproject.toml with no
// version is dropped when a lock file in the same folder or a folder above
// gives that name a version. PyPI names compare and are given as PEP 503 says.
export function mergePackages(lists) {
  const merged = new Map();
  const order = [];
  for (let l = 0; l < lists.length; l++) {
    const list = lists[l];
    if (!Array.isArray(list)) continue;
    for (let i = 0; i < list.length; i++) {
      const pkg = list[i];
      if (!pkg || typeof pkg !== 'object') continue;
      const ecosystem = pkg.ecosystem;
      let name = pkg.name;
      if (typeof ecosystem !== 'string' || typeof name !== 'string') continue;
      if (ecosystem === 'PyPI') name = pep503(name);
      const version = pkg.version === undefined ? null : pkg.version;
      const file = pkg.file;
      const key = ecosystem + '\u0000' + name + '\u0000' + (version === null ? '' : version);
      if (!merged.has(key)) {
        merged.set(key, { ecosystem, name, version, files: [] });
        order.push(key);
      }
      const item = merged.get(key);
      if (typeof file === 'string' && file !== '' && item.files.indexOf(file) === -1) {
        item.files.push(file);
      }
    }
  }
  const versionedFiles = new Map();
  for (let i = 0; i < order.length; i++) {
    const item = merged.get(order[i]);
    if (item.version !== null) {
      const nk = item.ecosystem + '\u0000' + item.name;
      if (!versionedFiles.has(nk)) versionedFiles.set(nk, []);
      versionedFiles.get(nk).push(...item.files);
    }
  }
  const result = [];
  for (let i = 0; i < order.length; i++) {
    const item = merged.get(order[i]);
    if (item.version === null && item.files.length > 0 && item.files.every(isManifestFile)) {
      const locks = versionedFiles.get(item.ecosystem + '\u0000' + item.name) || [];
      const covered = item.files.some((manifest) =>
        locks.some((lock) => !isManifestFile(lock) && isLockAboveOrSame(lock, manifest))
      );
      if (covered) continue;
    }
    result.push({ ecosystem: item.ecosystem, name: item.name, version: item.version, files: item.files });
  }
  return result;
}

// The package lists of a repo that were not read (task 108): the files of the
// table in the tree, with the folders of SKIP_DIRS and of the example folders
// left out. A file whose ecosystem the repo has a package of was read by
// GitHub, so it is not unread; a file of no ecosystem (null) always is. A
// `manifest.toml` counts only when a `project.toml` stands in the same folder.
// `paths` are the tree's paths, `packages` the merged packages of the repo.
// Gives the files grouped by label, the shallowest path first, each group
// { label, ecosystem, files } with the paths as the repo writes them. Pure.
export function unreadLists(paths, packages) {
  const list = Array.isArray(paths) ? paths : [];
  // the folders that hold a project.toml, in lower case
  const projectDirs = new Set();
  for (const path of list) {
    if (typeof path !== 'string' || path === '') continue;
    const { file, dirs } = splitPath(path);
    if (file.toLowerCase() === 'project.toml') projectDirs.add(dirs.join('/').toLowerCase());
  }
  const ecosystems = new Set();
  for (const pkg of Array.isArray(packages) ? packages : []) {
    if (pkg && typeof pkg.ecosystem === 'string' && pkg.ecosystem !== '') ecosystems.add(pkg.ecosystem);
  }
  const rows = [];
  for (const path of list) {
    if (typeof path !== 'string' || path === '') continue;
    const { file, dirs } = splitPath(path);
    let skipped = false;
    for (let i = 0; i < dirs.length; i++) {
      const dir = dirs[i].toLowerCase();
      if (SKIP_DIRS.indexOf(dir) !== -1 || UNREAD_SKIP_DIRS.indexOf(dir) !== -1) {
        skipped = true;
        break;
      }
    }
    if (skipped) continue;
    const lower = file.toLowerCase();
    let info = Object.prototype.hasOwnProperty.call(UNREAD_LISTS, lower) ? UNREAD_LISTS[lower] : null;
    if (!info) {
      for (let i = 0; i < UNREAD_EXTENSIONS.length; i++) {
        if (lower.endsWith(UNREAD_EXTENSIONS[i])) {
          info = { label: '.NET', ecosystem: 'NuGet' };
          break;
        }
      }
    }
    if (!info) continue;
    if (lower === 'manifest.toml' && !projectDirs.has(dirs.join('/').toLowerCase())) continue;
    if (info.ecosystem !== null && ecosystems.has(info.ecosystem)) continue; // GitHub read it
    rows.push({ path, label: info.label, ecosystem: info.ecosystem, depth: dirs.length });
  }
  rows.sort((a, b) => a.depth - b.depth || (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const groups = [];
  const byLabel = new Map();
  for (const row of rows) {
    let group = byLabel.get(row.label);
    if (!group) {
      group = { label: row.label, ecosystem: row.ecosystem, files: [] };
      byLabel.set(row.label, group);
      groups.push(group);
    }
    group.files.push(row.path);
  }
  return groups;
}

// The head of the note: the items of the groups, each the shallowest path with
// "+ N more" when the label holds more files, then " (label)". More than three
// labels: the first three and "and N more kinds". Pure.
function unreadHead(groups) {
  const items = [];
  for (const group of Array.isArray(groups) ? groups : []) {
    if (!group || !Array.isArray(group.files) || !group.files.length) continue;
    const more = group.files.length > 1 ? ' + ' + (group.files.length - 1) + ' more' : '';
    items.push(group.files[0] + more + ' (' + group.label + ')');
  }
  if (!items.length) return '';
  const shown = items.length > 3 ? items.slice(0, 3) : items;
  const rest = items.length - shown.length;
  return (
    UNREAD_NOTE_MARK +
    shown.join(', ') +
    (rest > 0 ? ' and ' + rest + (rest === 1 ? ' more kind' : ' more kinds') : '')
  );
}

// The note of one repo, one per repo (task 108): "Not read: mix.lock
// (Elixir).", several labels with commas, and more files of one label as the
// shallowest path and "+ 4 more". Empty when there is no group. Pure.
export function unreadNote(groups) {
  const head = unreadHead(groups);
  return head === '' ? '' : head + '.';
}

// The sentence of a repo that holds unread lists and no packages at all
// (task 108): "Not read: Package.resolved (Swift), so nothing could be
// checked." Empty when there is no group. Pure.
export function unreadSentence(groups) {
  const head = unreadHead(groups);
  return head === '' ? '' : head + ', so nothing could be checked.';
}