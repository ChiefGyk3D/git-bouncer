// A Rust repo is never called safe (issue #36, Cargo first). Deliberately blunt.
//
// `cargo build`, `cargo check` and rust-analyzer (which runs when an IDE opens the folder) compile and RUN
// a crate's `build.rs` build script and any procedural-macro crate it depends on, and cargo reads
// `.cargo/config(.toml)` (which can name a compiler wrapper or a runner) and `rust-toolchain(.toml)`.
// git-bouncer doesn't model any of that, and a hand-written TOML reader kept turning up differentials
// against cargo's real parser, so there is no content parsing here at all: file names only.
//
// A repo gets CARGO-BUILD-UNVERIFIED, a coverage gap (the result is never PASS, same mechanism as the .NET
// floor in dotnet-floor.js: exit code 2, "incomplete", "BUILD IT IN A SANDBOX" when it is the only gap),
// when any path in it, in any folder, has one of these names (compared folded, so case and Unicode
// spellings count):
//   Cargo.toml, Cargo.lock, build.rs, rust-toolchain, rust-toolchain.toml,
//   .cargo/config, .cargo/config.toml
// or any file whose name ends in .rs (a Rust source file: a repo with only .rs files is still a Rust repo).
// NOT covered: the build scripts and proc macros of crates.io dependencies (they only exist once cargo
// downloads them).

import path from 'node:path'
import { foldPath } from '../paths.js'
import { CARGO_FLOOR_ID } from '../findings.js'

export { CARGO_FLOOR_ID }

const NAMES = new Set(['cargo.toml', 'cargo.lock', 'build.rs', 'rust-toolchain', 'rust-toolchain.toml'])
const CARGO_DIR_FILES = new Set(['config', 'config.toml'])

/** Is this repo path one of the Cargo build inputs above? Name only, no content. */
export function isCargoBuildInput(rel) {
  const p = foldPath(String(rel).replace(/\\/g, '/'))
  const base = path.posix.basename(p)
  if (NAMES.has(base)) return true
  if (base.endsWith('.rs')) return true
  return CARGO_DIR_FILES.has(base) && path.posix.basename(path.posix.dirname(p)) === '.cargo'
}

/**
 * Add CARGO-BUILD-UNVERIFIED once, when any file is a Cargo build input.
 * @returns {boolean} whether the repo has Cargo build inputs
 */
export function addCargoFloor(findings, files) {
  const hits = []
  for (const rel of files) {
    if (isCargoBuildInput(rel)) { hits.push(rel); if (hits.length >= 4) break }
  }
  if (!hits.length) return false
  if (findings.has(CARGO_FLOOR_ID)) return true
  findings.add({
    id: CARGO_FLOOR_ID, severity: 'medium', file: hits[0], evidence: hits.join(', '),
    title: 'Build this Rust project only in a throwaway environment',
    detail: 'This is a Rust (Cargo) project. `cargo build` and `cargo check` can run code from the project (build scripts, procedural macros, a .cargo/config, a rust-toolchain), and so can rust-analyzer as soon as an IDE opens the folder. git-bouncer does not model that, so it never calls a Rust build safe, even when it finds nothing wrong. Build it, and open the folder in an IDE, only in a throwaway VM, container or Codespace with no credentials, not on your own machine. Build scripts of crates.io dependencies are not analysed.',
  })
  return true
}
