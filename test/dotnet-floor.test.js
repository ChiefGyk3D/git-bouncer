// 1.1.0: git-bouncer never calls a .NET build safe. Every repo with a .NET build input gets
// DOTNET-BUILD-UNVERIFIED (a coverage gap), from a plain name check that doesn't depend on dotnet.js.
// No network (nuget.org is a fake), no container (the host tests use a stub runtime).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { Findings, COVERAGE_GAPS, DOTNET_FLOOR_ID } from '../sandbox/scanner/findings.js'
import { contentChecks } from '../sandbox/scanner/checks/content.js'
import { dotnetChecks } from '../sandbox/scanner/checks/dotnet.js'
import { isDotnetBuildInput, addDotnetFloor } from '../sandbox/scanner/checks/dotnet-floor.js'
import { main } from '../src/cli.js'
import { EXIT } from '../src/verdict.js'
import { dotnetHandoffNote } from '../src/handoff.js'
import { fixture } from './helpers/fixture.js'
import { fakeNuget } from './helpers/fake-nuget.js'

const XCODE = '// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tobjects = {\n\t};\n\trootObject = 0;\n}\n'
const CSPROJ = '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>'

async function floorOf(files, { content = true, dotnet = true } = {}) {
  const fx = await fixture(files)
  const f = new Findings()
  try {
    if (content) await contentChecks(fx.dir, f)
    if (dotnet) { const r = await dotnetChecks(fx.dir, f, { fetch: fakeNuget({}).fetch }); await r.cleanup() }
    return f.toJSON().filter(x => x.id === DOTNET_FLOOR_ID)
  } finally { await fx.cleanup() }
}

test('the floor is a coverage gap: a .NET repo is never PASS', () => {
  assert.ok(COVERAGE_GAPS.has(DOTNET_FLOOR_ID))
})

const TRIGGERS = {
  'App.csproj': CSPROJ, 'src/Lib/Lib.fsproj': CSPROJ, 'a/b/c/d/e/f/g/Deep.vbproj': CSPROJ, 'native/Tool.vcxproj': '<Project />',
  'db/Db.sqlproj': '<Project />', 'Build.proj': '<Project />', 'App.sln': 'Microsoft Visual Studio Solution File', 'App.slnx': '<Solution />',
  'App.slnf': '{}', 'Shared/Shared.projitems': '<Project />', 'App.csproj.user': '<Project />', 'App.build.user': '<Project />',
  'Directory.Build.props': '<Project />', 'sub/Directory.Build.targets': '<Project />', 'Directory.Build.rsp': '-p:X=1',
  'Directory.Packages.props': '<Project />', 'MSBuild.rsp': '-p:X=1', 'packages.config': '<packages />', 'global.json': '{}',
  'NuGet.Config': '<configuration />', 'tools/nuget.config': '<configuration />', '.config/dotnet-tools.json': '{}',
  // Spellings a case-insensitive, normalization-insensitive filesystem treats as the same name.
  'DIRECTORY.BUILD.PROPS': '<Project />', 'App.c\u017Fproj': CSPROJ, 'NUGET.CONFIG': '<configuration />',
  // A *.pbxproj that is MSBuild XML (not Xcode's) is a project file MSBuild would build.
  'build.pbxproj': '<Project><Target Name="B" /></Project>',
}

for (const [name, body] of Object.entries(TRIGGERS)) {
  test(`DOTNET-BUILD-UNVERIFIED for ${JSON.stringify(name)}, from either check on its own, and only once`, async () => {
    const both = await floorOf({ [name]: body, 'README.md': 'x' })
    assert.equal(both.length, 1, name)
    assert.equal(both[0].severity, 'medium')
    assert.match(both[0].title, /only in a throwaway environment/)
    assert.match(both[0].detail, /never calls a \.NET build safe/)
    assert.ok(both[0].evidence.includes(name), both[0].evidence)
    assert.equal((await floorOf({ [name]: body }, { dotnet: false })).length, 1, `content.js alone: ${name}`)
    assert.equal((await floorOf({ [name]: body }, { content: false })).length, 1, `dotnet.js alone: ${name}`)
  })
}

test('no floor for a repo with no .NET build input: Node, a stray .props/.targets, Xcode projects (React Native)', async () => {
  for (const files of [
    { 'package.json': '{"name":"x"}', 'index.js': 'module.exports = 1\n' },
    { 'stray.props': '<Project />', 'build/x.targets': '<Project />', 'README.md': 'x' },
    { 'package.json': '{"name":"rn"}', 'ios/App.xcodeproj/project.pbxproj': XCODE, 'ios/Pods/Pods.xcodeproj/project.pbxproj': `\uFEFF${XCODE}` },
    { 'settings.user': 'x', 'json/global.json5': '{}' },
  ]) {
    assert.deepEqual(await floorOf(files), [], Object.keys(files).join(', '))
  }
  // Xcode's project files aren't .NET projects to dotnet.js either (they used to be read as broken XML).
  const fx = await fixture({ 'ios/App.xcodeproj/project.pbxproj': XCODE })
  try {
    const f = new Findings()
    const r = await dotnetChecks(fx.dir, f, { fetch: fakeNuget({}).fetch })
    await r.cleanup()
    assert.equal(r.found, false)
    assert.deepEqual(f.toJSON(), [])
  } finally { await fx.cleanup() }
})

test('isDotnetBuildInput and addDotnetFloor: names only, and `found` alone is enough', () => {
  for (const n of Object.keys(TRIGGERS)) assert.ok(isDotnetBuildInput(n), n)
  for (const n of ['package.json', 'x.props', 'x.targets', 'settings.user', 'global.json5', 'proj', 'src/proj/index.js']) assert.ok(!isDotnetBuildInput(n), n)
  const f = new Findings()
  assert.equal(addDotnetFloor(f, ['README.md'], { found: true }), true)
  assert.equal(addDotnetFloor(f, ['App.csproj']), true)
  assert.equal(f.toJSON().filter(x => x.id === DOTNET_FLOOR_ID).length, 1, 'added once')
  assert.equal(addDotnetFloor(new Findings(), ['README.md']), false)
})

test('the floor survives a flood of other findings (a coverage gap is never evicted)', async () => {
  const f = new Findings()
  for (let i = 0; i < 2000; i++) f.add({ id: `X-${i % 50}`, severity: 'high', title: 'noise' })
  addDotnetFloor(f, ['App.csproj'])
  assert.ok(f.toJSON().some(x => x.id === DOTNET_FLOOR_ID))
})

// --- How the host says it ---------------------------------------------------------------------------

const sink = () => ({ text: '', write(s) { this.text += s } })
const idCheck = async () => ({ findings: [], facts: { ownerType: 'Organization' }, complete: true })
const FLOOR = { id: DOTNET_FLOOR_ID, severity: 'medium', title: 'Build this .NET project only in a throwaway environment', file: 'App.csproj' }
function frame(nonce, findings, pm = { kind: 'dotnet', dotnet: true }) {
  const report = { schema: 1, status: 'ok', target: { url: 'https://github.com/owner/repo.git', commit: 'a'.repeat(40), tree: 'b'.repeat(40) },
    packageManager: pm, timings: { clone: 1, git: 1, content: 1, autorun: 1, dotnet: 1, dependencies: 1 }, findings }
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

test('a clean .NET repo: INCOMPLETE (exit 2), said as "build it in a sandbox", never "did not finish"', async () => {
  const r = await run(['scan', 'owner/repo', '--no-snyk'], [FLOOR])
  assert.equal(r.code, EXIT.ERROR)
  assert.match(r.err, /BUILD IT IN A SANDBOX\s+No known red flags, but git-bouncer never calls a \.NET build safe\./)
  assert.doesNotMatch(r.err, /did not finish/)
  const w = await run(['scan', 'owner/repo', '--no-snyk'], [FLOOR, { id: 'DEP-NUGET-BUILD-HOOK', severity: 'medium', title: 'runs a program' }])
  assert.match(w.err, /BUILD IT IN A SANDBOX\s+Look at the warnings above first; git-bouncer never calls a \.NET build safe\./)
  assert.doesNotMatch(w.err, /No red flags/)
})

test('with another coverage gap as well, the generic INCOMPLETE text stays', async () => {
  const r = await run(['scan', 'owner/repo', '--no-snyk'], [FLOOR, { id: 'DEP-NUGET-MISSING', severity: 'medium', title: 'not on nuget.org' }])
  assert.equal(r.code, EXIT.ERROR)
  assert.match(r.err, /\? INCOMPLETE\s+The pat-down did not finish/)
  assert.doesNotMatch(r.err, /BUILD IT IN A SANDBOX/)
})

test('a high finding on a .NET repo is still TURNED AWAY', async () => {
  const r = await run(['scan', 'owner/repo', '--no-snyk'], [FLOOR, { id: 'MSBUILD-BUILD-EVENT', severity: 'high', title: 'runs a DLL' }])
  assert.equal(r.code, EXIT.FAIL)
  assert.match(r.err, /TURNED AWAY/)
})

test('--json: verdict "incomplete" with the floor finding, nothing else changed', async () => {
  const r = await run(['scan', 'owner/repo', '--no-snyk', '--json'], [FLOOR])
  const j = JSON.parse(r.out.trim())
  assert.equal(j.verdict, 'incomplete')
  assert.equal(r.code, EXIT.ERROR)
  assert.ok(j.findings.some(f => f.id === DOTNET_FLOOR_ID))
})

test('clone: before the (default-no) prompt, the .NET note says why, and the after-clone note agrees', async () => {
  const r = await run(['clone', 'owner/repo', 'dest', '--no-snyk'], [FLOOR])
  assert.match(r.err, /Nothing known-bad was found\. Because this is a \.NET project, git-bouncer doesn't call it safe to build: build and open it only in a throwaway environment/)
  assert.doesNotMatch(r.err, /Some checks couldn't finish/)
  assert.match(r.err, /Not cloned/)
  const note = dotnetHandoffNote({ kind: 'dotnet' })
  assert.match(note, /never calls a \.NET build safe/)
  assert.match(note, /throwaway environment/)
})

test('the floor on its own (content checks only) for a file of any name starting with "#!" and carrying #: directives', async () => {
  const body = '#!/usr/bin/env dotnet\n#:package Acme.Helpers@1.0.0\nSystem.Console.WriteLine(1);\n'
  assert.equal((await floorOf({ tool: body }, { dotnet: false })).length, 1)
  assert.equal((await floorOf({ 'bin/deploy': '#!/bin/sh\necho hi\n' }, { dotnet: false })).length, 0)
})
