// .NET builds are never called safe (1.1.0).
//
// MSBuild is a programming language: what `dotnet restore`, `dotnet build` or an IDE opening the project
// runs depends on evaluating properties, conditions, imports, SDKs, NuGet packages and the machine itself.
// dotnet.js approximates that statically and reports everything it recognises, but three review rounds
// showed that build logic which only real evaluation reveals can always be written. So every repo with a
// .NET build input gets DOTNET-BUILD-UNVERIFIED, a coverage gap: the result is never PASS.
//
// The trigger is a plain name check over the full file listing, deliberately separate from dotnet.js's
// analysis, so no bug or blind spot there can stop it. contentChecks and dotnetChecks both call it (each
// with its own listing); the finding is added once.

import { openSync, readSync, closeSync } from 'node:fs'
import path from 'node:path'
import { foldPath } from '../paths.js'
import { DOTNET_FLOOR_ID } from '../findings.js'
import { isFileBasedApp, scriptUsesNuget, shebangApp } from './filebased.js'

export { DOTNET_FLOOR_ID }

// Folded base names that only .NET builds read.
const DOTNET_NAMES = new Set(['directory.build.props', 'directory.build.targets', 'directory.build.rsp', 'directory.packages.props',
  'directory.solution.props', 'directory.solution.targets', 'msbuild.rsp', 'packages.config', 'global.json', 'nuget.config', 'dotnet-tools.json'])
// Any project file (MSBuild builds any *.*proj), solutions, shared projects, and the per-project .user file
// MSBuild imports (<project file>.user: "App.csproj.user", "App.build.user").
const DOTNET_PATTERN = /\.[^./]*proj$|\.(sln|slnx|slnf|projitems)$|\.[^./]+\.user$/

/**
 * Xcode's project.pbxproj ends in "proj" but is an OpenStep property list, which MSBuild can't load (it
 * isn't XML). Every iOS and React Native repo has one, so a pbxproj that starts with Xcode's own header
 * line isn't a .NET build input. Anything else named *.pbxproj still counts.
 */
export function isXcodeProjectFile(abs) {
  let fd
  try {
    fd = openSync(abs, 'r')
    const b = Buffer.alloc(64)
    const got = readSync(fd, b, 0, 64, 0)
    let t = b.subarray(0, got).toString('latin1')
    if (t.startsWith('\u00EF\u00BB\u00BF')) t = t.slice(3)
    return /^\s*\/\/ !\$\*UTF8\*\$!/.test(t)
  } catch { return false } finally { if (fd !== undefined) closeSync(fd) }
}

/** Is this repo path a .NET build input? `abs` (optional) lets a *.pbxproj be told apart from Xcode's. */
export function isDotnetBuildInput(rel, abs) {
  const base = path.posix.basename(foldPath(String(rel).replace(/\\/g, '/')))
  if (DOTNET_NAMES.has(base)) return true
  if (!DOTNET_PATTERN.test(base)) return false
  if (base.endsWith('.pbxproj') && abs && isXcodeProjectFile(abs)) return false
  return true
}

/**
 * A .NET build input found by reading the file's start: a C# file-based app (`#:` or `#!` directives at the
 * top: `dotnet run app.cs` builds it, and so does the C# extension for VS Code), or a C#/F# script that pulls
 * NuGet packages (`#r "nuget: ..."`). 1.1.0 release audit: a lone Program.cs with `#:package` had no other
 * trigger.
 */
export function isDotnetSourceInput(rel, abs) {
  const ext = path.posix.extname(foldPath(String(rel)))
  if (ext === '.cs') return isFileBasedApp(abs)
  if ((ext === '.csx' || ext === '.fsx') && scriptUsesNuget(abs)) return true
  // Any other file the SDK would run as an app: it starts with "#!" and has a #: directive (round 3).
  return shebangApp(abs) !== null
}

/**
 * Add DOTNET-BUILD-UNVERIFIED once, when any file is a .NET build input (or the caller already knows the
 * repo is a .NET one: `found`).
 * @param {{root?: string, found?: boolean}} [opts]  root: the repo folder (to read *.pbxproj headers)
 * @returns {boolean} whether the repo has .NET build inputs
 */
export function addDotnetFloor(findings, files, { root, found = false } = {}) {
  const hits = []
  for (const rel of files) {
    if (isDotnetBuildInput(rel, root ? path.join(root, rel) : undefined)) { hits.push(rel); if (hits.length >= 4) break }
  }
  // No project, solution or NuGet file: a file-based app or a NuGet-pulling script is enough (read from disk).
  if (!hits.length && root) {
    for (const rel of files) if (isDotnetSourceInput(rel, path.join(root, rel))) { hits.push(rel); break }
  }
  if (!hits.length && !found) return false
  if (findings.has(DOTNET_FLOOR_ID)) return true
  findings.add({
    id: DOTNET_FLOOR_ID, severity: 'medium', file: hits[0] ?? null, evidence: hits.join(', ') || '.NET project',
    title: 'Build this .NET project only in a throwaway environment',
    detail: 'MSBuild is a programming language. `dotnet restore`, `dotnet build`, and opening the project in Visual Studio, Rider or C# Dev Kit can run code in ways no static check can fully see, so git-bouncer never calls a .NET build safe, even when it finds nothing wrong. Build and open it in a throwaway VM, container or Codespace with no credentials, not on your own machine.',
  })
  return true
}
