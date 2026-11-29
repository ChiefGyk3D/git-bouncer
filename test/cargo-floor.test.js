// Issue #36 (Cargo first): a Cargo project whose build runs repo code (build.rs, proc-macro crate) gets
// CARGO-BUILD-UNVERIFIED, a coverage gap: never PASS. A plain library crate does not. Fixtures are generated.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { Findings, COVERAGE_GAPS, CARGO_FLOOR_ID } from '../sandbox/scanner/findings.js'
import { contentChecks } from '../sandbox/scanner/checks/content.js'
import { readCargoToml, addCargoFloor } from '../sandbox/scanner/checks/cargo-floor.js'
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

test('the floor is a coverage gap: such a Cargo repo is never PASS', () => {
  assert.ok(COVERAGE_GAPS.has(CARGO_FLOOR_ID))
})

const TRIGGERS = {
  'build.rs beside Cargo.toml': { 'Cargo.toml': PKG, 'build.rs': 'fn main() {}\n', 'src/main.rs': MAIN },
  'build key naming a script': { 'Cargo.toml': `${PKG}build = "tools/gen.rs"\n`, 'tools/gen.rs': 'fn main() {}\n', 'src/main.rs': MAIN },
  'build = true': { 'Cargo.toml': `${PKG}build = true\n`, 'src/main.rs': MAIN },
  'dotted package.build key': { 'Cargo.toml': 'package.name = "d"\npackage.build = "b.rs"\n', 'src/main.rs': MAIN },
  'proc-macro crate': { 'Cargo.toml': `${PKG}\n[lib]\nproc-macro = true\n`, 'src/lib.rs': '// macros\n' },
  'proc_macro spelling and a comment': { 'Cargo.toml': `${PKG}\n[lib]  # the lib\nproc_macro = true # yes\n`, 'src/lib.rs': '\n' },
  'inline lib table': { 'Cargo.toml': `lib = { proc-macro = true }\n${PKG}`, 'src/lib.rs': '\n' },
  'workspace member with build.rs': { 'Cargo.toml': '[workspace]\nmembers = ["crates/a"]\n', 'crates/a/Cargo.toml': PKG, 'crates/a/build.rs': 'fn main() {}\n', 'crates/a/src/lib.rs': '\n' },
  'workspace member proc-macro': { 'Cargo.toml': '[workspace]\nmembers = ["m"]\n', 'm/Cargo.toml': `${PKG}[lib]\nproc-macro = true\n`, 'm/src/lib.rs': '\n' },
  'odd case of names': { 'CARGO.TOML': PKG, 'BUILD.RS': 'fn main() {}\n' },
}
for (const [name, files] of Object.entries(TRIGGERS)) {
  test(`CARGO-BUILD-UNVERIFIED: ${name}; reported once, medium, and the result is not PASS`, async () => {
    const all = await scan(files)
    const hit = floor(all)
    assert.equal(hit.length, 1, name)
    assert.equal(hit[0].severity, 'medium')
    assert.match(hit[0].title, /only in a throwaway environment/)
    assert.match(hit[0].detail, /never calls this build safe/)
    assert.match(hit[0].detail, /IDE opens the folder/)
    assert.match(hit[0].detail, /crates\.io dependencies are not analysed/)
    assert.notEqual(verdictOf(all), 'pass')
  })
}

test('false positives: crates with no build script and no proc macro do not trigger it', async () => {
  for (const files of [
    { 'Cargo.toml': PKG, 'src/main.rs': MAIN },
    { 'Cargo.toml': `${PKG}\n[dependencies]\nserde = "1"\n\n[lib]\nname = "demo"\nproc-macro = false\n`, 'src/lib.rs': '\n' },
    { 'Cargo.toml': `${PKG}build = false\n`, 'src/main.rs': MAIN },
    // Multi-line arrays and strings, lib crate types, a toolchain without a path: all readable, none run code.
    { 'Cargo.toml': '[workspace]\nmembers = [\n  "a", # first\n  "b",\n]\nresolver = "2"\n', 'a/Cargo.toml': `${PKG}\n[lib]\ncrate-type = ["rlib", "cdylib"]\n[dependencies]\nx = { version = "1", features = ["a"] }\ndoc = """\nline\n"""\n`, 'a/src/lib.rs': '\n', 'rust-toolchain.toml': '[toolchain]\nchannel = "stable"\n' },
    { 'rust-toolchain': 'stable\n', 'Cargo.toml': PKG, 'src/main.rs': MAIN },
    // "build" and "proc-macro" under other tables are not the package's build script or the lib's flag.
    { 'Cargo.toml': `${PKG}\n[profile.dev]\nbuild = "x"\n\n[package.metadata.docs]\nproc-macro = true\n`, 'src/main.rs': MAIN },
    { 'Cargo.toml': `${PKG}\n# build = "b.rs"\n# proc-macro = true\n`, 'src/main.rs': MAIN },
    // A build.rs with no Cargo.toml beside it isn't a Cargo build script.
    { 'tools/build.rs': 'fn main() {}\n', 'README.md': 'x' },
    { 'package.json': '{"name":"x"}', 'index.js': '1\n' },
  ]) {
    const all = await scan(files)
    assert.deepEqual(floor(all), [], Object.keys(files).join(', '))
    assert.equal(verdictOf(all), 'pass', `plain crate stays PASS: ${Object.keys(files).join(', ')}`)
  }
})

const LS = String.fromCharCode(0x2028)
const MORE = {
  'build = false does not cancel a build.rs': { 'Cargo.toml': `${PKG}build = false\n`, 'build.rs': 'fn main() {}\n', 'src/main.rs': MAIN },
  'lone CR line breaks, build key on a later line': { 'Cargo.toml': '[package]\rname = "x"\rbuild = "b.rs"\r', 'src/main.rs': MAIN },
  'crate-type string': { 'Cargo.toml': `${PKG}\n[lib]\ncrate-type = "proc-macro"\n`, 'src/lib.rs': '\n' },
  'crate-type array, multi-line, odd case': { 'Cargo.toml': `${PKG}\n[lib]\ncrate-type = [\n  "rlib",\n  "Proc-Macro",\n]\n`, 'src/lib.rs': '\n' },
  'crate-type in an inline lib table': { 'Cargo.toml': `lib = { crate-type = ["proc-macro"] }\n${PKG}`, 'src/lib.rs': '\n' },
  'crate-type with an escape': { 'Cargo.toml': `${PKG}\n[lib]\ncrate-type = ["proc\\u002dmacro"]\n`, 'src/lib.rs': '\n' },
  '.cargo/config.toml at the root': { 'Cargo.toml': PKG, '.cargo/config.toml': '[build]\nrustc-wrapper = "x"\n', 'src/main.rs': MAIN },
  '.cargo/config (no extension) above a member': { 'Cargo.toml': '[workspace]\nmembers = ["m"]\n', '.cargo/config': '[build]\n', 'm/Cargo.toml': PKG, 'm/src/lib.rs': '\n' },
  '.cargo/config.toml in the crate folder': { 'c/Cargo.toml': PKG, 'c/.cargo/config.toml': '[build]\n', 'c/src/lib.rs': '\n' },
  'rust-toolchain.toml with a path key': { 'Cargo.toml': PKG, 'rust-toolchain.toml': '[toolchain]\npath = "tools/rust"\n', 'src/main.rs': MAIN },
  'rust-toolchain with a path key, above a member': { 'rust-toolchain': 'path = "x"\n', 'a/b/Cargo.toml': PKG, 'a/b/src/lib.rs': '\n' },
  'a manifest line that is not a key, header or comment': { 'Cargo.toml': `${PKG}this is not toml\n`, 'src/main.rs': MAIN },
  'an unterminated multi-line value': { 'Cargo.toml': `${PKG}deps = [\n "a",\n`, 'src/main.rs': MAIN },
  'a Unicode line separator in the manifest': { 'Cargo.toml': `${PKG}# note${LS}build = "b.rs"\n`, 'src/main.rs': MAIN },
  'a NUL byte (UTF-16 manifest)': { 'Cargo.toml': Buffer.from(`${String.fromCharCode(0xFEFF)}${PKG}`, 'utf16le'), 'src/main.rs': MAIN },
  'bytes that are not UTF-8': { 'Cargo.toml': Buffer.concat([Buffer.from(PKG), Buffer.from([0xff, 0xfe, 0x80, 0x0a])]), 'src/main.rs': MAIN },
}
for (const [name, files] of Object.entries(MORE)) {
  test(`CARGO-BUILD-UNVERIFIED fails closed: ${name}`, async () => {
    const all = await scan(files)
    assert.equal(floor(all).length, 1, name)
    assert.notEqual(verdictOf(all), 'pass')
  })
}

test('negative: a .cargo folder with no config file and a toolchain with no path stay clean', async () => {
  const all = await scan({ 'Cargo.toml': PKG, '.cargo/notes.txt': 'x', 'rust-toolchain.toml': '[toolchain]\nchannel = "1.80"\n', 'src/main.rs': MAIN })
  assert.deepEqual(floor(all), [])
})

test('readCargoToml and addCargoFloor: what is read, and added once', () => {
  assert.equal(readCargoToml(`${PKG}build = "b.rs"`).buildKey, true)
  assert.equal(readCargoToml('[lib]\nproc-macro = true').procMacro, true)
  assert.equal(readCargoToml(PKG).unreadable, false)
  const f = new Findings()
  assert.equal(addCargoFloor(f, ['README.md']), false)
  assert.equal(addCargoFloor(f, ['Cargo.toml']), true, 'a Cargo.toml that cannot be read counts (cannot tell)')
  assert.equal(addCargoFloor(f, ['Cargo.toml']), true)
  assert.equal(floor(f.toJSON()).length, 1)
})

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
