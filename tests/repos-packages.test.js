// The package readers: pure functions, tested without a browser and without a
// network. Each reader gives a list of { ecosystem, name, version, file }; the
// version is the exact one or null for a range or nothing.
import test from 'node:test';
import assert from 'node:assert/strict';
import { fromSbom, isPackageFile, readPackageFile, mergePackages, unreadLists, unreadNote, unreadSentence } from '../site/repos/packages.js';

// readOk reads a good file and hands back the list of packages.
function readOk(path, text) {
  const out = readPackageFile(path, text);
  assert.equal(out.error, undefined, 'no error for ' + path);
  assert.ok(Array.isArray(out.packages), 'the packages are a list');
  return out.packages;
}

// brief writes each package as "ecosystem name@version", a version of null as
// just the name, so the cases stay short.
function brief(list) {
  return list.map((p) => p.ecosystem + ' ' + p.name + (p.version === null ? '' : '@' + p.version));
}

// ---------------------------------------------------------------------------
// the SBOM
// ---------------------------------------------------------------------------

test('fromSbom reads the purl of every ecosystem', () => {
  const locators = [
    'pkg:npm/%40babel/core@7.1.0',
    'pkg:maven/group/artifact@1',
    'pkg:golang/github.com/a/b@v1.2.3',
    'pkg:composer/a/b',
    'pkg:pypi/django@4.2',
    'pkg:gem/rails@7.0',
    'pkg:cargo/serde@1.0',
    'pkg:nuget/Newtonsoft.Json@13.0',
    'pkg:pub/foo@2.0',
    'pkg:hex/myhex@1.0',
  ];
  const sbom = {
    sbom: {
      packages: locators.map((referenceLocator, i) => ({
        name: 'p' + i,
        externalRefs: [{ referenceType: 'purl', referenceLocator }],
      })),
    },
  };
  const out = fromSbom(sbom);
  assert.equal(out.skipped, 0);
  assert.deepEqual(out.packages, [
    { ecosystem: 'npm', name: '@babel/core', version: '7.1.0' },
    { ecosystem: 'Maven', name: 'group:artifact', version: '1' },
    { ecosystem: 'Go', name: 'github.com/a/b', version: '1.2.3' },
    { ecosystem: 'Packagist', name: 'a/b', version: null },
    { ecosystem: 'PyPI', name: 'django', version: '4.2' },
    { ecosystem: 'RubyGems', name: 'rails', version: '7.0' },
    { ecosystem: 'crates.io', name: 'serde', version: '1.0' },
    { ecosystem: 'NuGet', name: 'Newtonsoft.Json', version: '13.0' },
    { ecosystem: 'Pub', name: 'foo', version: '2.0' },
    { ecosystem: 'Hex', name: 'myhex', version: '1.0' },
  ]);
});

test('fromSbom leaves out the repo, githubactions and unknown types, and counts them', () => {
  const sbom = {
    sbom: {
      packages: [
        { name: 'repo', externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:github/owner/repo@1' }] },
        { name: 'act', externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:githubactions/setup-node@v3' }] },
        { name: 'unk', externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:unknown/thing@1' }] },
        { name: 'noref' },
        { name: 'ok', externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:npm/lodash@4.17.0' }] },
      ],
    },
  };
  const out = fromSbom(sbom);
  assert.equal(out.packages.length, 1);
  assert.equal(out.packages[0].name, 'lodash');
  assert.equal(out.skipped, 4);
});

test('a versionInfo that is a range gives no version, an exact one does', () => {
  const ranges = ['>= 1.2, < 2', '^4.17', '~> 1.0', '*', '1.2.x', ''];
  const out = fromSbom({
    sbom: {
      packages: ranges.map((versionInfo) => ({
        versionInfo,
        externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:pypi/range' }],
      })),
    },
  });
  assert.equal(out.packages.length, ranges.length);
  for (const p of out.packages) assert.equal(p.version, null);
  const exact = fromSbom({
    sbom: {
      packages: [{ versionInfo: '1.2.3', externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:pypi/exact' }] }],
    },
  });
  assert.deepEqual(exact.packages, [{ ecosystem: 'PyPI', name: 'exact', version: '1.2.3' }]);
});

// finding: the version in a purl is percent encoded too
test('fromSbom decodes a percent-encoded version in the purl', () => {
  const out = fromSbom({
    sbom: {
      packages: [
        {
          externalRefs: [
            { referenceType: 'purl', referenceLocator: 'pkg:cargo/tikv-jemalloc-sys@0.7.1%2B5.3.1-0-g81034ce' },
          ],
        },
      ],
    },
  });
  assert.deepEqual(out.packages, [
    { ecosystem: 'crates.io', name: 'tikv-jemalloc-sys', version: '0.7.1+5.3.1-0-g81034ce' },
  ]);
});

test('fromSbom takes an object or a JSON string and never throws', () => {
  const obj = { sbom: { packages: [{ externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:npm/x@1.0.0' }] }] } };
  assert.deepEqual(fromSbom(obj).packages, [{ ecosystem: 'npm', name: 'x', version: '1.0.0' }]);
  assert.deepEqual(fromSbom(JSON.stringify(obj)).packages, [{ ecosystem: 'npm', name: 'x', version: '1.0.0' }]);
  assert.deepEqual(fromSbom(null), { packages: [], skipped: 0 });
  assert.deepEqual(fromSbom('{ broken'), { packages: [], skipped: 0 });
});

// ---------------------------------------------------------------------------
// which files we read
// ---------------------------------------------------------------------------

test('isPackageFile skips the folders that hold no real package files', () => {
  assert.equal(isPackageFile('package.json'), true);
  assert.equal(isPackageFile('src/package.json'), true);
  assert.equal(isPackageFile('node_modules/foo/package.json'), false);
  assert.equal(isPackageFile('vendor/composer.lock'), false);
  assert.equal(isPackageFile('bower_components/x/yarn.lock'), false);
  assert.equal(isPackageFile('testdata/package-lock.json'), false);
  assert.equal(isPackageFile('fixtures/package.json'), false);
  assert.equal(isPackageFile('__fixtures__/package.json'), false);
  assert.equal(isPackageFile('node_modules'), false);
  assert.equal(isPackageFile('README.md'), false);
});

test('requirements*.txt and a .txt in a requirements/ folder are read', () => {
  assert.equal(isPackageFile('requirements.txt'), true);
  assert.equal(isPackageFile('requirements-dev.txt'), true);
  assert.equal(isPackageFile('requirements/base.txt'), true);
  assert.equal(isPackageFile('config/requirements/prod.txt'), true);
  assert.equal(isPackageFile('notes.txt'), false);
  assert.deepEqual(brief(readOk('requirements-dev.txt', 'foo==1.0')), ['PyPI foo@1.0']);
});

// ---------------------------------------------------------------------------
// npm lock files
// ---------------------------------------------------------------------------

// finding: the name is everything after the LAST node_modules/, and a key
// without one is a workspace folder of the repo itself
test('package-lock reads a scoped name after the last node_modules/ and leaves out workspaces', () => {
  const text = JSON.stringify({
    lockfileVersion: 3,
    packages: {
      '': { name: 'root' },
      'node_modules/@npmcli/template-oss': { version: '5.3.0' },
      'node_modules/@tufjs/models': { version: '1.0.0' },
      'node_modules/foo/node_modules/@tufjs/models': { version: '2.0.0' },
      'workspaces/arborist': { name: 'arborist' },
      docs: {},
    },
  });
  assert.deepEqual(brief(readOk('package-lock.json', text)), [
    'npm @npmcli/template-oss@5.3.0',
    'npm @tufjs/models@1.0.0',
    'npm @tufjs/models@2.0.0',
  ]);
});

test('package-lock keeps the root, link and alias rules', () => {
  const text = JSON.stringify({
    lockfileVersion: 3,
    packages: {
      '': { name: 'root', version: '1.0.0' },
      'node_modules/foo': { version: '1.2.3' },
      'node_modules/alias': { name: 'real', version: '2.0.0' },
      'node_modules/linked': { link: true },
    },
  });
  assert.deepEqual(brief(readOk('package-lock.json', text)), ['npm foo@1.2.3', 'npm real@2.0.0']);
});

test('npm-shrinkwrap.json reads like package-lock', () => {
  const text = JSON.stringify({ lockfileVersion: 2, packages: { 'node_modules/a': { version: '1.0.0' } } });
  assert.deepEqual(brief(readOk('npm-shrinkwrap.json', text)), ['npm a@1.0.0']);
});

test('package-lock lockfileVersion 1 reads the nested tree', () => {
  const text = JSON.stringify({
    lockfileVersion: 1,
    dependencies: {
      foo: { version: '1.0.0', dependencies: { bar: { version: '2.0.0' } } },
      baz: { version: '3.0.0' },
    },
  });
  assert.deepEqual(brief(readOk('package-lock.json', text)), ['npm foo@1.0.0', 'npm bar@2.0.0', 'npm baz@3.0.0']);
});

// finding: a version "npm:real@1.2.3" is the package real 1.2.3
test('package-lock version 1 reads an npm: alias version', () => {
  const text = JSON.stringify({ lockfileVersion: 1, dependencies: { foo: { version: 'npm:real@1.2.3' } } });
  assert.deepEqual(brief(readOk('package-lock.json', text)), ['npm real@1.2.3']);
});

test('a package entry with no version gives null', () => {
  const text = JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/a': {} } });
  assert.deepEqual(brief(readOk('package-lock.json', text)), ['npm a']);
});

// ---------------------------------------------------------------------------
// yarn.lock
// ---------------------------------------------------------------------------

test('yarn.lock version 1 reads the classic form', () => {
  const text = '# yarn lockfile v1\n\n\n"foo@^1.0.0":\n  version "1.2.3"\n  resolved "https://x"\n\n"bar@~2.0.0":\n  version "2.0.1"\n';
  assert.deepEqual(brief(readOk('yarn.lock', text)), ['npm foo@1.2.3', 'npm bar@2.0.1']);
});

test('yarn.lock the newer YAML form reads the version:', () => {
  const text = '__metadata:\n  version: 8\n  cacheKey: "abc"\n\n"lodash@npm:^4.17.0":\n  version: 4.17.21\n  resolution: "lodash@npm:4.17.21"\n';
  assert.deepEqual(brief(readOk('yarn.lock', text)), ['npm lodash@4.17.21']);
});

// finding: the name ends at the first @ after position 0; link:, portal:, file:
// entries are left out
test('yarn.lock reads the name at the first @ and leaves out link, portal and file', () => {
  const text =
    '# yarn lockfile v1\n\n' +
    '"typescript@patch:typescript@npm%3A^5.9.2#optional!builtin<compat/typescript>":\n  version "5.9.2"\n\n' +
    '"foo@link:../foo":\n  version "1.0.0"\n\n' +
    '"bar@portal:../bar":\n  version "1.0.0"\n\n' +
    '"baz@file:../baz.tgz":\n  version "1.0.0"\n';
  assert.deepEqual(brief(readOk('yarn.lock', text)), ['npm typescript@5.9.2']);
});

// ---------------------------------------------------------------------------
// pnpm-lock.yaml
// ---------------------------------------------------------------------------

test('pnpm-lock.yaml reads the keys of versions 5, 6 and 9', () => {
  const v5 = 'lockfileVersion: 5\n\npackages:\n\n  /a/1.0.0:\n    resolution: {integrity: x}\n';
  assert.deepEqual(brief(readOk('pnpm-lock.yaml', v5)), ['npm a@1.0.0']);
  const v9 =
    'lockfileVersion: 9\n\npackages:\n\n  b@2.0.0:\n    resolution: {integrity: y}\n\n  c@3.0.0(peer@1.0.0):\n    resolution: {integrity: z}\n';
  assert.deepEqual(brief(readOk('pnpm-lock.yaml', v9)), ['npm b@2.0.0', 'npm c@3.0.0']);
});

// finding: the peer brackets stand inside brackets, so the key is cut at its
// FIRST "("
test('pnpm-lock.yaml cuts a nested peer key at the first bracket', () => {
  const text =
    'lockfileVersion: 9\n\npackages:\n\n' +
    '  @babel/x@7.26.8(@babel/core@7.26.9(supports-color@9.4.0))(eslint@7.32.0):\n    resolution: {integrity: x}\n';
  assert.deepEqual(brief(readOk('pnpm-lock.yaml', text)), ['npm @babel/x@7.26.8']);
});

// ---------------------------------------------------------------------------
// requirements files and pyproject.toml
// ---------------------------------------------------------------------------

test('requirements.txt reads == and === versions and leaves the rest null', () => {
  const text = [
    '# a comment',
    'foo==1.2.3',
    'bar===2.0.0',
    'baz>=1.0',
    'qux',
    'extra[secure]==3.0.0',
    'marker==4.0.0 ; python_version>"3"',
    'hash==5.0.0 \\',
    '  --hash=sha256:abc',
    '-r other.txt',
    '--index-url https://x',
    '',
  ].join('\n');
  assert.deepEqual(brief(readOk('requirements.txt', text)), [
    'PyPI foo@1.2.3',
    'PyPI bar@2.0.0',
    'PyPI baz',
    'PyPI qux',
    'PyPI extra@3.0.0',
    'PyPI marker@4.0.0',
    'PyPI hash@5.0.0',
  ]);
});

// finding: after the name only the end, a space or one of "<>=!~[(@;," may
// follow, so a git or https URL is no name; and "name (==x)" gives x
test('requirements reads the paren form and leaves out git and https lines', () => {
  const text = 'poetry-core (==2.5.0)\ngit+https://github.com/a/b\nhttps://x/y.whl\nfoo==1.0\n';
  assert.deepEqual(brief(readOk('requirements.txt', text)), ['PyPI poetry-core@2.5.0', 'PyPI foo@1.0']);
});

test('pyproject.toml reads project.dependencies, where == gives a version', () => {
  const text = '[project]\nname = "x"\ndependencies = [\n  "poetry-core (==2.5.0)",\n  "build (>=1.2.1,<2.0.0)",\n  "baz",\n]\n';
  assert.deepEqual(brief(readOk('pyproject.toml', text)), ['PyPI poetry-core@2.5.0', 'PyPI build', 'PyPI baz']);
});

// ---------------------------------------------------------------------------
// poetry.lock, uv.lock, Pipfile.lock
// ---------------------------------------------------------------------------

test('poetry.lock and uv.lock read the packages and leave out editable and virtual', () => {
  const text =
    '[[package]]\nname = "Foo_Bar"\nversion = "1.2.3"\n\n' +
    '[[package]]\nname = "ed"\nversion = "0.1.0"\nsource = { editable = true }\n\n' +
    '[[package]]\nname = "vi"\nversion = "9.9"\nsource = { virtual = true }\n\n' +
    '[[package]]\nname = "reg"\nversion = "2.0"\nsource = { registry = "https://x" }\n';
  const expected = ['PyPI foo-bar@1.2.3', 'PyPI reg@2.0'];
  assert.deepEqual(brief(readOk('poetry.lock', text)), expected);
  assert.deepEqual(brief(readOk('uv.lock', text)), expected);
});

// finding: read the develop section too
test('Pipfile.lock reads the default and develop sections', () => {
  const text = JSON.stringify({
    _meta: {},
    default: { flask: { version: '==2.0.1' } },
    develop: { pytest: { version: '==7.0.0' }, requests: '*' },
  });
  assert.deepEqual(brief(readOk('Pipfile.lock', text)), ['PyPI flask@2.0.1', 'PyPI pytest@7.0.0', 'PyPI requests']);
});

// ---------------------------------------------------------------------------
// go.mod, Cargo.lock, composer.lock, Gemfile.lock
// ---------------------------------------------------------------------------

test('go.mod reads require single and block, replaces, and drops local paths', () => {
  const text =
    'module example.com/x\n\ngo 1.20\n\n' +
    'require (\n' +
    '\tgithub.com/single/mod v1.0.0\n' +
    '\tgithub.com/block/a v1.2.3\n' +
    '\tgithub.com/local/x v0.0.0\n' +
    '\tgithub.com/rep/y v1.0.0\n' +
    ')\n\n' +
    'require github.com/extra/z v0.1.0\n\n' +
    'replace github.com/local/x => ../local\n\n' +
    'replace github.com/rep/y => github.com/new/y v2.1.0\n';
  assert.deepEqual(brief(readOk('go.mod', text)), [
    'Go github.com/single/mod@1.0.0',
    'Go github.com/block/a@1.2.3',
    'Go github.com/new/y@2.1.0',
    'Go github.com/extra/z@0.1.0',
  ]);
});

test('Cargo.lock reads only the entries with a registry source', () => {
  const text =
    'version = 3\n\n' +
    '[[package]]\nname = "serde"\nversion = "1.0.197"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n\n' +
    '[[package]]\nname = "local-crate"\nversion = "0.1.0"\n\n' +
    '[[package]]\nname = "path-dep"\nversion = "0.2.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n';
  assert.deepEqual(brief(readOk('Cargo.lock', text)), ['crates.io serde@1.0.197', 'crates.io path-dep@0.2.0']);
});

test('composer.lock reads both lists and drops the leading v', () => {
  const text = JSON.stringify({
    packages: [{ name: 'laravel/framework', version: 'v9.5.0' }],
    'packages-dev': [{ name: 'phpunit/phpunit', version: 'v10.5.1' }],
  });
  assert.deepEqual(brief(readOk('composer.lock', text)), [
    'Packagist laravel/framework@9.5.0',
    'Packagist phpunit/phpunit@10.5.1',
  ]);
});

test('Gemfile.lock reads the four-space specs of the GEM section', () => {
  const text = 'GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.0.4)\n    rack (~> 2.2)\n\nPLATFORMS\n  ruby\n';
  assert.deepEqual(brief(readOk('Gemfile.lock', text)), ['RubyGems rails@7.0.4', 'RubyGems rack']);
});

// finding: a gem version holds no "-", the rest is the platform
test('Gemfile.lock drops the platform after the version', () => {
  const text = 'GEM\n  specs:\n    ffi (1.17.1-x86_64-linux-gnu)\n    ffi (1.17.1)\n';
  assert.deepEqual(brief(readOk('Gemfile.lock', text)), ['RubyGems ffi@1.17.1', 'RubyGems ffi@1.17.1']);
});

// ---------------------------------------------------------------------------
// packages.lock.json, pom.xml, package.json
// ---------------------------------------------------------------------------

// finding: leave out the entries with "type": "Project"
test('packages.lock.json reads the resolved versions and leaves out Project', () => {
  const text = JSON.stringify({
    version: 1,
    dependencies: {
      'net8.0': {
        'Newtonsoft.Json': { type: 'Direct', requested: '[13.0.1, 14.0.0)', resolved: '13.0.3' },
        Serilog: { type: 'Direct', requested: '3.1.1', resolved: '3.1.1' },
        'MyProject': { type: 'Project', requested: '1.0.0', resolved: '1.0.0' },
      },
    },
  });
  assert.deepEqual(brief(readOk('packages.lock.json', text)), ['NuGet Newtonsoft.Json@13.0.3', 'NuGet Serilog@3.1.1']);
});

// finding: read the optionalDependencies too
test('package.json reads the names, and a version only where one is pinned', () => {
  const text = JSON.stringify({
    dependencies: { lodash: '^4.17.0' },
    devDependencies: { jest: '29.0.0' },
    optionalDependencies: { fsevents: '^2.3.0' },
  });
  assert.deepEqual(brief(readOk('package.json', text)), ['npm lodash', 'npm jest@29.0.0', 'npm fsevents']);
});

// finding: ${project.version} takes the project's own version, not the parent's
test('pom.xml uses the project own version, not the parent', () => {
  const text =
    '<project><parent><groupId>org.parent</groupId><artifactId>p</artifactId><version>2.0.0</version></parent>' +
    '<groupId>org.own</groupId><artifactId>app</artifactId><version>1.0.0</version>' +
    '<dependencies><dependency><groupId>a</groupId><artifactId>b</artifactId><version>${project.version}</version></dependency></dependencies></project>';
  assert.deepEqual(brief(readOk('pom.xml', text)), ['Maven a:b@1.0.0']);
});

test('pom.xml follows a property that names another property', () => {
  const text =
    '<project><properties><a.version>1.5</a.version><b.version>${a.version}</b.version></properties>' +
    '<dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>${b.version}</version></dependency></dependencies></project>';
  assert.deepEqual(brief(readOk('pom.xml', text)), ['Maven g:a@1.5']);
});

test('pom.xml takes a versionless dependency from the dependencyManagement and lists it once', () => {
  const text =
    '<project><dependencyManagement><dependencies><dependency><groupId>g</groupId><artifactId>m</artifactId><version>3.0.0</version></dependency></dependencies></dependencyManagement>' +
    '<dependencies><dependency><groupId>g</groupId><artifactId>m</artifactId></dependency></dependencies></project>';
  assert.deepEqual(brief(readOk('pom.xml', text)), ['Maven g:m@3.0.0']);
});

test('pom.xml lists the dependencyManagement of a BOM', () => {
  const text =
    '<project><parent><groupId>org.parent</groupId><artifactId>p</artifactId><version>2.0.0</version></parent>' +
    '<groupId>org.own</groupId><artifactId>bom</artifactId>' +
    '<dependencyManagement><dependencies><dependency><groupId>g</groupId><artifactId>m</artifactId><version>3.0.0</version></dependency></dependencies></dependencyManagement></project>';
  assert.deepEqual(brief(readOk('pom.xml', text)), ['Maven g:m@3.0.0']);
});

test('pom.xml resolves the project group in a dependency', () => {
  const text =
    '<project><groupId>org.own</groupId><artifactId>app</artifactId>' +
    '<dependencies><dependency><groupId>${project.groupId}</groupId><artifactId>lib</artifactId><version>1.0</version></dependency></dependencies></project>';
  assert.deepEqual(brief(readOk('pom.xml', text)), ['Maven org.own:lib@1.0']);
});

test('pom.xml does not take the ids of the exclusions', () => {
  const text =
    '<project><dependencies><dependency><groupId>g</groupId><artifactId>m</artifactId><version>1.0</version>' +
    '<exclusions><exclusion><groupId>ex</groupId><artifactId>cluded</artifactId></exclusion></exclusions></dependency></dependencies></project>';
  assert.deepEqual(brief(readOk('pom.xml', text)), ['Maven g:m@1.0']);
});

test('pom.xml reads properties and leaves out a commented dependency', () => {
  const text =
    '<project><version>1.0.0</version><properties><spring.version>5.3.0</spring.version></properties><dependencies>' +
    '<dependency><groupId>org.springframework</groupId><artifactId>spring-core</artifactId><version>${spring.version}</version></dependency>' +
    '<dependency><groupId>org.novers</groupId><artifactId>plain</artifactId></dependency>' +
    '<dependency><groupId>org.unknown</groupId><artifactId>prop</artifactId><version>${missing.prop}</version></dependency>' +
    '</dependencies><!-- <dependency><groupId>org.comment</groupId><artifactId>out</artifactId></dependency> --></project>';
  assert.deepEqual(brief(readOk('pom.xml', text)), [
    'Maven org.springframework:spring-core@5.3.0',
    'Maven org.novers:plain',
    'Maven org.unknown:prop',
  ]);
});

// ---------------------------------------------------------------------------
// merging
// ---------------------------------------------------------------------------

test('mergePackages keeps the same name and version once with its files', () => {
  const merged = mergePackages([
    [
      { ecosystem: 'npm', name: 'lodash', version: '4.17.0', file: 'package-lock.json' },
      { ecosystem: 'npm', name: 'lodash', version: '4.17.0', file: 'yarn.lock' },
      { ecosystem: 'npm', name: 'lodash', version: '4.17.0', file: 'package-lock.json' },
    ],
  ]);
  assert.deepEqual(merged, [{ ecosystem: 'npm', name: 'lodash', version: '4.17.0', files: ['package-lock.json', 'yarn.lock'] }]);
});

test('mergePackages drops a version-less manifest name a lock file in the folder or above versions', () => {
  assert.deepEqual(
    mergePackages([
      [{ ecosystem: 'npm', name: 'x', version: null, file: 'frontend/package.json' }],
      [{ ecosystem: 'npm', name: 'x', version: '1.0.0', file: 'frontend/package-lock.json' }],
    ]),
    [{ ecosystem: 'npm', name: 'x', version: '1.0.0', files: ['frontend/package-lock.json'] }]
  );
  assert.deepEqual(
    mergePackages([
      [{ ecosystem: 'npm', name: 'x', version: null, file: 'frontend/package.json' }],
      [{ ecosystem: 'npm', name: 'x', version: '1.0.0', file: 'package-lock.json' }],
    ]),
    [{ ecosystem: 'npm', name: 'x', version: '1.0.0', files: ['package-lock.json'] }]
  );
  assert.equal(
    mergePackages([
      [{ ecosystem: 'npm', name: 'x', version: null, file: 'frontend/package.json' }],
      [{ ecosystem: 'npm', name: 'x', version: '1.0.0', file: 'backend/package-lock.json' }],
    ]).length,
    2
  );
  assert.deepEqual(mergePackages([[{ ecosystem: 'npm', name: 'x', version: null, file: 'package.json' }]]), [
    { ecosystem: 'npm', name: 'x', version: null, files: ['package.json'] },
  ]);
});

test('mergePackages compares PyPI names as PEP 503 says', () => {
  const merged = mergePackages([
    [{ ecosystem: 'PyPI', name: 'Foo_Bar', version: '1.0', file: 'requirements.txt' }],
    [{ ecosystem: 'PyPI', name: 'foo-bar', version: '1.0', file: 'poetry.lock' }],
  ]);
  assert.deepEqual(merged, [{ ecosystem: 'PyPI', name: 'foo-bar', version: '1.0', files: ['requirements.txt', 'poetry.lock'] }]);
});

// ---------------------------------------------------------------------------
// broken, wrong kind, empty, BOM, Windows line ends, object-key names, size
// ---------------------------------------------------------------------------

// finding: a text lock file that is something else is unreadable, not empty
test('a wrong-kind text lock file is unreadable, a blank one is empty', () => {
  assert.deepEqual(readPackageFile('yarn.lock', '<html>Not found</html>'), { error: 'unreadable' });
  assert.deepEqual(readPackageFile('pnpm-lock.yaml', '<html>x</html>'), { error: 'unreadable' });
  assert.deepEqual(readPackageFile('poetry.lock', '<html>x</html>'), { error: 'unreadable' });
  assert.deepEqual(readPackageFile('uv.lock', 'garbage'), { error: 'unreadable' });
  assert.deepEqual(readPackageFile('Cargo.lock', '<html>x</html>'), { error: 'unreadable' });
  assert.deepEqual(readPackageFile('go.mod', 'not a module file'), { error: 'unreadable' });
  assert.deepEqual(readPackageFile('pom.xml', '<html>x</html>'), { error: 'unreadable' });
  assert.deepEqual(readPackageFile('Gemfile.lock', '<html>x</html>'), { error: 'unreadable' });
  // a blank file is valid and holds nothing
  assert.deepEqual(readPackageFile('yarn.lock', ''), { packages: [] });
  assert.deepEqual(readPackageFile('go.mod', '   '), { packages: [] });
});

test('a broken JSON file gives an error', () => {
  assert.deepEqual(readPackageFile('package-lock.json', '{ not json'), { error: 'unreadable' });
  assert.deepEqual(readPackageFile('package.json', '[1,2,3]'), { error: 'unreadable' });
  assert.deepEqual(readPackageFile('package-lock.json', ''), { packages: [] });
  assert.deepEqual(readPackageFile('notes.md', 'x'), { error: 'unreadable' });
});

test('a BOM and Windows line ends are read', () => {
  const json = JSON.stringify({ lockfileVersion: 3, packages: { 'node_modules/a': { version: '1.0.0' } } });
  assert.deepEqual(brief(readOk('package-lock.json', '\uFEFF' + json)), ['npm a@1.0.0']);
  assert.deepEqual(brief(readOk('requirements.txt', 'foo==1.0\r\nbar==2.0\r\n')), ['PyPI foo@1.0', 'PyPI bar@2.0']);
});

test('a package called __proto__ or constructor works', () => {
  const text = '{"lockfileVersion":1,"dependencies":{"__proto__":{"version":"1.0.0"},"constructor":{"version":"2.0.0"}}}';
  const packages = readOk('package-lock.json', text);
  assert.deepEqual(brief(packages), ['npm __proto__@1.0.0', 'npm constructor@2.0.0']);
  assert.equal(mergePackages([packages]).length, 2);
});

// finding: every reader must be linear; 5 MB of any of these below a second
test('large and odd files are read in linear time', () => {
  const budget = 1000;
  let began = Date.now();
  // 20000 packages in a package-lock
  const packages = {};
  for (let i = 0; i < 20000; i++) packages['node_modules/pkg' + i] = { version: '1.0.' + i };
  const out = readPackageFile('package-lock.json', JSON.stringify({ lockfileVersion: 3, packages }));
  assert.equal(out.packages.length, 20000);
  assert.ok(Date.now() - began < budget, '20000 packages: ' + (Date.now() - began) + 'ms');
  // an unclosed TOML array of 5 MB
  began = Date.now();
  const toml = '[[package]]\nname = "a"\nversion = "1.0"\n' + 'a = [\n"x",\n'.repeat(250000);
  readPackageFile('uv.lock', toml);
  assert.ok(Date.now() - began < budget, '5 MB open TOML array: ' + (Date.now() - began) + 'ms');
  // 20000 unclosed dependency tags
  began = Date.now();
  readPackageFile('pom.xml', '<project>' + '<dependency>'.repeat(20000));
  assert.ok(Date.now() - began < budget, '20000 open dependency: ' + (Date.now() - began) + 'ms');
  // 20000 unclosed comments
  began = Date.now();
  readPackageFile('pom.xml', '<project>' + '<!--'.repeat(20000));
  assert.ok(Date.now() - began < budget, '20000 open comments: ' + (Date.now() - began) + 'ms');
  // a 5 MB requirements file
  began = Date.now();
  readPackageFile('requirements.txt', 'foo==1.0\n'.repeat(500000));
  assert.ok(Date.now() - began < budget, '5 MB requirements: ' + (Date.now() - began) + 'ms');
  // a 5 MB pom with many dependencies
  began = Date.now();
  const manyDeps = '<project><dependencies>' + '<dependency><groupId>g</groupId><artifactId>a' + '</artifactId><version>1.0</version></dependency>'.repeat(20000) + '</dependencies></project>';
  const pomOut = readPackageFile('pom.xml', manyDeps);
  assert.ok(pomOut.packages.length > 0);
  assert.ok(Date.now() - began < budget, '5 MB pom: ' + (Date.now() - began) + 'ms');
});

// names and versions that came out wrong with the files of real repos

const read = (path, text) => (readPackageFile(path, text).packages || []).map((p) => `${p.name} ${p.version}`);

test('pnpm: a quoted key with peers has no quote in its name, and version 5 keys read', () => {
  const quoted = "lockfileVersion: '9.0'\nsnapshots:\n  '@babel/core@7.1.0(supports-color@8.0.0)':\n    a: 1\n";
  assert.deepEqual(read('pnpm-lock.yaml', quoted), ['@babel/core 7.1.0']);
  const five = 'lockfileVersion: 5.4\npackages:\n  /foo/1.0.0_react@17.0.2:\n    a: 1\n  /@a/b/2.0.0_react@17.0.2:\n    a: 1\n';
  assert.deepEqual(read('pnpm-lock.yaml', five), ['foo 1.0.0', '@a/b 2.0.0']);
});

test('yarn: every name of a key counts, and an alias gives the real package', () => {
  const classic = '# yarn lockfile v1\n\n"short@npm:string-width@^4.2.0", string-width@^4.1.0:\n  version "4.2.3"\n';
  assert.deepEqual(read('yarn.lock', classic), ['string-width 4.2.3']);
  const berry = '__metadata:\n  version: 8\n\n"@a/b@npm:^1.0.0, @a/b@npm:^1.1.0":\n  version: 1.2.0\n';
  assert.deepEqual(read('yarn.lock', berry), ['@a/b 1.2.0']);
});

test('pyproject: a list on one line, single quotes, and no other list of the section', () => {
  const one = '[project]\ndependencies = ["flask==2.0.0", "celery[redis]>=5"] # why\nclassifiers = [\n  "Programming Language :: Python",\n]\n';
  assert.deepEqual(read('pyproject.toml', one), ['flask 2.0.0', 'celery null']);
  const many = "[project]\ndependencies = [\n  'a==1.0', \"b\", # c\n  \"c[x]==2.0\"]\n";
  assert.deepEqual(read('pyproject.toml', many), ['a 1.0', 'b null', 'c 2.0']);
});

test('requirements: a comment gives no version and plain text is no package', () => {
  const text = 'foo # see bar==1.2\nThis is a text\nflask==1.0 # why\nx >= 1\nz==1.0 --hash=sha256:aa\n';
  assert.deepEqual(read('requirements.txt', text), ['foo null', 'flask 1.0', 'x null', 'z 1.0']);
});

test('package.json: a folder of the repo is no package, and an alias gives the real one', () => {
  const text = JSON.stringify({ dependencies: { a: '1.2.3', b: '^1', c: 'workspace:*', d: 'file:../d', e: 'npm:real@1.0.0' } });
  assert.deepEqual(read('package.json', text), ['a 1.2.3', 'b null', 'real 1.0.0']);
});

test('go.mod: a replace of another version changes nothing', () => {
  assert.deepEqual(read('go.mod', 'module m\nrequire a.b/c v1.2.0\nreplace a.b/c v1.0.0 => ../c\n'), ['a.b/c 1.2.0']);
  assert.deepEqual(read('go.mod', 'module m\nrequire a.b/c v1.2.0\nreplace a.b/c v1.2.0 => ../c\n'), []);
});

test('pom: a version after the exclusions counts, spaces do not, and a half known version is none', () => {
  const dep = (id, more) => `<dependency><groupId> g </groupId><artifactId>${id}</artifactId>${more}</dependency>`;
  const text = `<project><dependencies>${dep('a', '<exclusions><exclusion><groupId>q</groupId></exclusion></exclusions><version>1.2</version>')}${dep('b', '<version>1.${x}</version>')}</dependencies></project>`;
  assert.deepEqual(read('pom.xml', text), ['g:a 1.2', 'g:b null']);
});

// ---------------------------------------------------------------------------
// the package lists a repo holds but the page cannot read (task 108)
// ---------------------------------------------------------------------------

test('unreadLists names every list of the table, each label once', () => {
  const groups = unreadLists(
    [
      'mix.lock',
      'rebar.lock',
      'pubspec.lock',
      'pom.xml',
      'build.gradle',
      'build.gradle.kts',
      'gradle.lockfile',
      'package.resolved',
      'podfile.lock',
      'packages.config',
      'app.csproj',
      'a.fsproj',
      'b.vbproj',
      'directory.packages.props',
      'bun.lock',
      'bun.lockb',
      'deno.lock',
      'pdm.lock',
      'environment.yml',
      'conan.lock',
      'conanfile.txt',
      'conanfile.py',
      'vcpkg.json',
      'renv.lock',
      'cabal.project.freeze',
      'stack.yaml.lock',
      'cpanfile',
      'cpanfile.snapshot',
      'sub/manifest.toml',
      'sub/project.toml',
      'gems.locked',
    ],
    []
  );
  const byLabel = new Map(groups.map((g) => [g.label, g]));
  assert.equal(byLabel.size, groups.length, 'each label once');
  // the groups and their ecosystems, label by label
  const shape = {};
  for (const g of groups) shape[g.label] = { ecosystem: g.ecosystem, files: g.files.slice().sort() };
  assert.deepEqual(shape, {
    Elixir: { ecosystem: 'Hex', files: ['mix.lock'] },
    Erlang: { ecosystem: 'Hex', files: ['rebar.lock'] },
    Dart: { ecosystem: 'Pub', files: ['pubspec.lock'] },
    Java: { ecosystem: 'Maven', files: ['build.gradle', 'build.gradle.kts', 'gradle.lockfile', 'pom.xml'] },
    Swift: { ecosystem: null, files: ['package.resolved'] },
    CocoaPods: { ecosystem: null, files: ['podfile.lock'] },
    '.NET': { ecosystem: 'NuGet', files: ['a.fsproj', 'app.csproj', 'b.vbproj', 'directory.packages.props', 'packages.config'] },
    JavaScript: { ecosystem: 'npm', files: ['bun.lock', 'bun.lockb', 'deno.lock'] },
    Python: { ecosystem: 'PyPI', files: ['environment.yml', 'pdm.lock'] },
    'C++': { ecosystem: null, files: ['conan.lock', 'conanfile.py', 'conanfile.txt', 'vcpkg.json'] },
    R: { ecosystem: null, files: ['renv.lock'] },
    Haskell: { ecosystem: null, files: ['cabal.project.freeze', 'stack.yaml.lock'] },
    Perl: { ecosystem: null, files: ['cpanfile', 'cpanfile.snapshot'] },
    Julia: { ecosystem: null, files: ['sub/manifest.toml'] },
    Ruby: { ecosystem: 'RubyGems', files: ['gems.locked'] },
  });
});

test('a file in an example or test folder does not count', () => {
  const groups = unreadLists(
    [
      'examples/mix.lock',
      'test/support/mix.lock',
      'tests/podfile.lock',
      'example/app/podfile.lock',
      'docs/gems.locked',
      'e2e/b/podfile.lock',
      'benchmark/x.csproj',
      'benchmarks/y.csproj',
      'template/z/podfile.lock',
      'templates/a/mix.lock',
      'node_modules/mix.lock',
      'vendor/rebar.lock',
      'fixtures/podfile.lock',
      'mix.lock',
    ],
    []
  );
  assert.deepEqual(groups.map((g) => g.files), [['mix.lock']]);
});

test('a list GitHub has read is not unread, and a list of no ecosystem always is', () => {
  // Maven read by GitHub: the pom files say nothing
  assert.deepEqual(unreadLists(['pom.xml', 'build.gradle', 'mix.lock'], [{ ecosystem: 'Maven', name: 'g:a', version: null }]).map((g) => g.label), ['Elixir']);
  // npm, PyPI, NuGet, RubyGems, Pub, Hex read: their files say nothing
  assert.deepEqual(unreadLists(['bun.lock', 'pdm.lock', 'packages.config', 'gems.locked', 'pubspec.lock', 'rebar.lock'], [
    { ecosystem: 'npm', name: 'a', version: null },
    { ecosystem: 'PyPI', name: 'b', version: null },
    { ecosystem: 'NuGet', name: 'C', version: null },
    { ecosystem: 'RubyGems', name: 'd', version: null },
    { ecosystem: 'Pub', name: 'e', version: null },
    { ecosystem: 'Hex', name: 'f', version: null },
  ]), []);
  // a list of no ecosystem (null) is unread whatever the repo holds
  assert.deepEqual(
    unreadLists(['package.resolved', 'podfile.lock', 'renv.lock'], [{ ecosystem: 'npm', name: 'a', version: '1.0.0' }]).map((g) => g.label),
    ['Swift', 'CocoaPods', 'R']
  );
});

test('manifest.toml counts only with a project.toml in the same folder', () => {
  assert.deepEqual(unreadLists(['manifest.toml'], []), []);
  assert.deepEqual(unreadLists(['manifest.toml', 'Project.toml'], []).map((g) => g.label), ['Julia']);
  assert.deepEqual(unreadLists(['a/manifest.toml', 'Project.toml'], []), []);
  assert.deepEqual(unreadLists(['a/manifest.toml', 'a/project.toml'], []).map((g) => g.label), ['Julia']);
  assert.deepEqual(unreadLists(['manifest.toml', 'a/project.toml'], []), []);
});

test('names in other case are found and named as the repo writes them', () => {
  const groups = unreadLists(['Podfile.lock', 'MIX.lock', 'App.CSPROJ', 'MANIFEST.TOML', 'PROJECT.TOML'], []);
  const shape = {};
  for (const g of groups) shape[g.label] = g.files;
  assert.deepEqual(shape, {
    CocoaPods: ['Podfile.lock'],
    Elixir: ['MIX.lock'],
    '.NET': ['App.CSPROJ'],
    Julia: ['MANIFEST.TOML'],
  });
});

test('the files are grouped by label, the shallowest path first', () => {
  const groups = unreadLists(['deep/a/mix.lock', 'mix.lock', 'app/pom.xml', 'app/sub/pom.xml', 'Podfile.lock'], []);
  assert.deepEqual(groups.map((g) => g.label), ['CocoaPods', 'Elixir', 'Java']);
  assert.deepEqual(groups[1].files, ['mix.lock', 'deep/a/mix.lock']);
  assert.deepEqual(groups[2].files, ['app/pom.xml', 'app/sub/pom.xml']);
});

test('the note names one list, several lists, and more kinds than three', () => {
  assert.equal(unreadNote(unreadLists(['mix.lock'], [])), 'Not read: mix.lock (Elixir).');
  assert.equal(unreadNote(unreadLists(['mix.lock', 'podfile.lock'], [])), 'Not read: mix.lock (Elixir), podfile.lock (CocoaPods).');
  // five labels: the three shallowest by path stand, then the count of the rest
  assert.equal(
    unreadNote(unreadLists(['mix.lock', 'podfile.lock', 'package.resolved', 'renv.lock', 'cpanfile'], [])),
    'Not read: cpanfile (Perl), mix.lock (Elixir), package.resolved (Swift) and 2 more kinds.'
  );
  assert.equal(
    unreadNote(unreadLists(['mix.lock', 'podfile.lock', 'package.resolved', 'renv.lock'], [])),
    'Not read: mix.lock (Elixir), package.resolved (Swift), podfile.lock (CocoaPods) and 1 more kind.'
  );
});

test('several files of one label name the shallowest path and the rest', () => {
  assert.equal(
    unreadNote(unreadLists(['app/pom.xml', 'pom.xml', 'b/pom.xml', 'c/pom.xml', 'd/pom.xml'], [])),
    'Not read: pom.xml + 4 more (Java).'
  );
});

test('the sentence of a repo with only unread lists and no packages', () => {
  assert.equal(unreadSentence(unreadLists(['Package.resolved'], [])), 'Not read: Package.resolved (Swift), so nothing could be checked.');
  assert.equal(unreadSentence([]), '');
  assert.equal(unreadNote([]), '');
});
