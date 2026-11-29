// Issue #36 (Cargo first): any Rust (Cargo) repo gets CARGO-BUILD-UNVERIFIED, a coverage gap: never PASS.
// Deliberately blunt: file names only, no content parsing. A repo with none of those names does not.
// Fixtures are generated at run time.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { Findings, COVERAGE_GAPS, CARGO_FLOOR_ID } from '../sandbox/scanner/findings.js'
import { contentChecks } from '../sandbox/scanner/checks/content.js'
import { isCargoBuildInput, addCargoFloor } from '../sandbox/scanner/checks/cargo-floor.js'
import { main } from '../src/cli.js'
import { EXIT } from '../src/verdict.js'
import { cargoHandoffNote } from '../src/handoff.js'
import { fixture } from './helpers/fixture.js'
import { verdictOf } from './helpers/dotnet-verdict.js'

const PKG = '[package]\nname = "demo"\nversion = "0.1.0"\nedition = "2021"\n'
const MAIN = 'fn main() { println!("hi"); }\n'

async function scan(files) {
  const fx = await fixture(files)
  const f = new Findings()
  try {
    await contentChecks(fx.dir, f)
    return f.toJSON()
  } finally { await fx.cleanup() }
}
const floor = list => list.filter(x => x.id === CARGO_FLOOR_ID)

test('the floor is a coverage gap: a Rust repo is never PASS', () => {
  assert.ok(COVERAGE_GAPS.has(CARGO_FLOOR_ID))
})

// Any one of these names triggers it, whatever is inside the file.
const TRIGGERS = {
  'Cargo.toml': { 'Cargo.toml': PKG, 'src/main.rs': MAIN },
  'Cargo.toml, empty': { 'Cargo.toml': '' },
  'Cargo.lock alone': { 'Cargo.lock': '# lock\n' },
  'build.rs alone': { 'build.rs': 'fn main() {}\n' },
  'build.rs in a nested folder': { 'crates/x/build.rs': 'fn main() {}\n' },
  '.cargo/config.toml alone': { '.cargo/config.toml': '[build]\n' },
  '.cargo/config alone': { '.cargo/config': '[build]\n' },
  'nested .cargo/config.toml': { 'a/b/.cargo/config.toml': '[build]\n' },
  'rust-toolchain alone': { 'rust-toolchain': 'stable\n' },
  'rust-toolchain.toml alone': { 'rust-toolchain.toml': '[toolchain]\nchannel = "stable"\n' },
  'case spelling Cargo.TOML': { 'Cargo.TOML': PKG },
  'upper case CARGO.TOML and BUILD.RS': { 'sub/CARGO.TOML': PKG, 'sub/BUILD.RS': '\n' },
  'case spelling .CARGO/Config.Toml': { '.CARGO/Config.Toml': '\n' },
  'case spelling Rust-Toolchain.TOML': { 'Rust-Toolchain.TOML': '\n' },
  'only Rust sources: src/main.rs': { 'src/main.rs': MAIN },
  'only Rust sources: lib.rs, nested, upper case': { 'a/b/lib.rs': '\n', 'c/MAIN.RS': '\n' },
  'workspace member only': { 'crates/a/Cargo.toml': PKG, 'crates/a/src/lib.rs': '\n' },
}
for (const [name, files] of Object.entries(TRIGGERS)) {
  test(`CARGO-BUILD-UNVERIFIED: ${name}; once, medium, and the result is not PASS`, async () => {
    const all = await scan(files)
    const hit = floor(all)
    assert.equal(hit.length, 1, name)
    assert.equal(hit[0].severity, 'medium')
    assert.match(hit[0].title, /only in a throwaway environment/)
    assert.match(hit[0].detail, /never calls a Rust build safe/)
    assert.match(hit[0].detail, /IDE opens the folder/)
    assert.match(hit[0].detail, /crates\.io dependencies are not analysed/)
    assert.notEqual(verdictOf(all), 'pass')
  })
}

test('false positives: a repo with none of those names does not trigger it', async () => {
  for (const files of [
    { 'package.json': '{"name":"x"}', 'index.js': '1\n' },
    { '.cargo/notes.txt': 'x', 'README.md': 'x' },
    { 'cargo.toml.bak': PKG, 'config.toml': '\n', 'docs/rust-toolchain.md': 'x' },
    { 'cargo/config.toml': '\n', 'x.cargo/config': '\n' },
    { 'notes.rs.txt': 'x', 'rs/readme.md': 'x', 'src/rs': 'x', 'a.rsx': 'x' },
  ]) {
    const all = await scan(files)
    assert.deepEqual(floor(all), [], Object.keys(files).join(', '))
    assert.equal(verdictOf(all), 'pass', Object.keys(files).join(', '))
  }
})

test('isCargoBuildInput and addCargoFloor: names only, and added once', () => {
  for (const n of ['Cargo.toml', 'a/Cargo.lock', 'x/build.rs', '.cargo/config', 'z/.cargo/config.toml', 'rust-toolchain', 'rust-toolchain.toml', 'a\\b\\Cargo.toml', 'src/main.rs', 'LIB.RS']) assert.ok(isCargoBuildInput(n), n)
  for (const n of ['package.json', 'Cargo.toml.orig', 'build.rs.txt', 'config.toml', 'cargo/config.toml', 'src/lib.rs.txt', 'rs', 'x.rsx']) assert.ok(!isCargoBuildInput(n), n)
  const f = new Findings()
  assert.equal(addCargoFloor(f, ['README.md']), false)
  assert.equal(addCargoFloor(f, ['Cargo.toml']), true)
  assert.equal(addCargoFloor(f, ['x/build.rs']), true)
  assert.equal(floor(f.toJSON()).length, 1)
})

// --- How the host says it ---------------------------------------------------------------------------
// --- How the host says it ---------------------------------------------------------------------------

const sink = () => ({ text: '', write(s) { this.text += s } })
const idCheck = async () => ({ findings: [], facts: { ownerType: 'Organization' }, complete: true })
const FLOOR = { id: CARGO_FLOOR_ID, severity: 'medium', title: 'Build this Rust project only in a throwaway environment', file: 'Cargo.toml' }
function frame(nonce, findings) {
  const report = { schema: 1, status: 'ok', target: { url: 'https://github.com/owner/repo.git', commit: 'a'.repeat(40), tree: 'b'.repeat(40) },
    packageManager: { kind: 'none' }, timings: { clone: 1, git: 1, content: 1, autorun: 1, dotnet: 1, dependencies: 1 }, findings }
  return `-----BEGIN BOUNCER REPORT ${nonce}-----\n${JSON.stringify(report)}\n-----END BOUNCER REPORT ${nonce}-----\n`
}
async function run(args, findings) {
  const out = sink()
  const err = sink()
  const runtime = { name: 'stub', describe: () => 'stub', available: async () => ({ ok: true }), readFile: async () => null, destroy: async () => {},
    scan: async ({ nonce }) => ({ reportText: frame(nonce, findings), session: { name: 'x' } }) }
  const code = await main(args, { stdout: out, stderr: err, prompter: { interactive: false, confirm: async () => false }, idCheck, runtime })
  return { code, out: out.text, err: err.text }
}

test('a clean Cargo repo with a build script: INCOMPLETE (exit 2), says build in a sandbox and no IDE', async () => {
  const r = await run(['scan', 'owner/repo', '--no-snyk'], [FLOOR])
  assert.equal(r.code, EXIT.ERROR)
  assert.match(r.err, /BUILD IT IN A SANDBOX\s+No known red flags, but git-bouncer never calls a Rust build safe\.\s+Do not open the folder in an IDE on this machine\./)
  assert.doesNotMatch(r.err, /did not finish/)
  const w = await run(['scan', 'owner/repo', '--no-snyk'], [FLOOR, { id: 'X-WARN', severity: 'medium', title: 'look' }])
  assert.match(w.err, /BUILD IT IN A SANDBOX\s+Look at the warnings above first; git-bouncer never calls a Rust build safe\./)
})

test('a high finding on a Cargo repo is still TURNED AWAY; --json says incomplete for the floor alone', async () => {
  const r = await run(['scan', 'owner/repo', '--no-snyk'], [FLOOR, { id: 'X-HIGH', severity: 'high', title: 'bad' }])
  assert.equal(r.code, EXIT.FAIL)
  assert.match(r.err, /TURNED AWAY/)
  const j = JSON.parse((await run(['scan', 'owner/repo', '--no-snyk', '--json'], [FLOOR])).out.trim())
  assert.equal(j.verdict, 'incomplete')
  assert.ok(j.findings.some(x => x.id === CARGO_FLOOR_ID))
})

test('the handoff note says no IDE and no build, and only appears with the finding', () => {
  assert.equal(cargoHandoffNote([]), null)
  assert.equal(cargoHandoffNote(undefined), null)
  assert.match(cargoHandoffNote([FLOOR]), /rust-analyzer.*Do not open the folder in an IDE.*throwaway environment/s)
})

test('before the clone prompt, a Rust repo is told no IDE; clean result then "Not cloned"', async () => {
  const r = await run(['clone', 'owner/repo', '--no-snyk'], [FLOOR])
  assert.match(r.err, /Nothing known-bad was found\. Because this is a Rust project, git-bouncer doesn't call it safe to build: build it, and open the folder in an IDE, only in a throwaway environment/)
  assert.doesNotMatch(r.err, /Some checks couldn't finish/)
})
