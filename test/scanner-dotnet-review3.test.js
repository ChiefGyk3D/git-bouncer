// Fixes from the third .NET review (1.1.0) that matter even with the never-PASS floor: shapes that must
// still FAIL, and ordinary repos that must not. Generated fixtures; no network (nuget.org is a fake).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { Findings } from '../sandbox/scanner/findings.js'
import { dotnetChecks } from '../sandbox/scanner/checks/dotnet.js'
import { contentChecks } from '../sandbox/scanner/checks/content.js'
import { ruleVerdicts } from './helpers/dotnet-verdict.js'
import { fixture, j } from './helpers/fixture.js'
import { makeNupkg } from './helpers/zip.js'
import { fakeNuget } from './helpers/fake-nuget.js'

const ids = list => list.map(f => `${f.id}:${f.severity}${f.evidence ? ` [${f.evidence.slice(0, 80)}]` : ''}`).join('\n')
async function scan(files, feed = {}) {
  const fx = await fixture(files)
  const nuget = fakeNuget(feed)
  const f = new Findings()
  try {
    await contentChecks(fx.dir, f)
    const r = await dotnetChecks(fx.dir, f, { fetch: nuget.fetch })
    await r.cleanup()
    const findings = f.toJSON()
    return { ...ruleVerdicts(findings, Object.keys(files)), findings, calls: nuget.calls.filter(u => /\.nupkg$/.test(u)).map(u => u.split('/').pop()) }
  } finally { await fx.cleanup() }
}
const csproj = (body = '') => `<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup>${body}</Project>`
const PS = j('powershell -e', 'nc ZQBjAGgAbwA=')
const EVIL = `<Project><Target Name="Run" BeforeTargets="Build"><Exec Command="${PS}" /></Target></Project>`

// --- C-1: C++ build events (the 2021 ZINC .vcxproj) ---------------------------------------------------

const vcx = defs => `<?xml version="1.0" encoding="utf-8"?>
<Project DefaultTargets="Build" ToolsVersion="15.0" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <ItemGroup Label="ProjectConfigurations"><ProjectConfiguration Include="Debug|x64"><Configuration>Debug</Configuration><Platform>x64</Platform></ProjectConfiguration></ItemGroup>
  <Import Project="$(VCTargetsPath)\\Microsoft.Cpp.Default.props" />
  ${defs}
  <ItemGroup><ClCompile Include="main.cpp" /></ItemGroup>
  <Import Project="$(VCTargetsPath)\\Microsoft.Cpp.targets" />
</Project>`

test('C-1: the 2021 ZINC .vcxproj pre-build event (rundll32 of a committed "database") is a FAIL', async () => {
  const cmd = j('powershell -executionpolicy bypass -Command "if([Environment]::OSVersion.version.Major -eq \'10\'){Set-ItemProperty -Path \'HKCU:\\Control Panel\\International\' -Name \'iCalendarType\' -Value \'1\';}"; ', 'rund', 'll32 x64\\Debug\\Browse.VC.db,ENGINE_get_RAND 7am1cKZAEb9Nl1pL 4201')
  const r = await scan({
    'VS_vulnerability/vcxproj/VS_vulnerability.vcxproj': vcx(`<ItemDefinitionGroup Condition="'$(Configuration)|$(Platform)'=='Debug|x64'"><PreBuildEvent><Command>${cmd}</Command></PreBuildEvent></ItemDefinitionGroup>`),
    'VS_vulnerability/vcxproj/main.cpp': 'int main(){}',
    'VS_vulnerability/vcxproj/x64/Debug/Browse.VC.db': 'SQLite format 3\0',
  })
  assert.equal(r.verdict, 'fail', ids(r.findings))
  assert.ok(r.findings.some(f => f.id === 'MSBUILD-BUILD-EVENT' && f.severity === 'high'), ids(r.findings))
  assert.ok(r.findings.some(f => f.id === 'MSBUILD-EXEC' && f.severity === 'high'), 'content.js sees it too')
})

test('C-1: PostBuildEvent, PreLinkEvent, CustomBuildStep metadata and CustomBuild items are commands', async () => {
  const run = j('rund', 'll32 helper.dll,Init')
  for (const defs of [
    `<ItemDefinitionGroup><PostBuildEvent><Command>${run}</Command></PostBuildEvent></ItemDefinitionGroup>`,
    `<ItemDefinitionGroup><PreLinkEvent><Command>${run}</Command></PreLinkEvent></ItemDefinitionGroup>`,
    `<ItemDefinitionGroup><CustomBuildStep><Command>${run}</Command><Outputs>x</Outputs></CustomBuildStep></ItemDefinitionGroup>`,
    `<ItemGroup><CustomBuild Include="x.asm"><Command>${run}</Command><Outputs>x.obj</Outputs></CustomBuild></ItemGroup>`,
  ]) {
    const r = await scan({ 'Tool.vcxproj': vcx(defs), 'helper.dll': 'MZ' })
    assert.equal(r.verdict, 'fail', `${defs}\n${ids(r.findings)}`)
  }
  // An ordinary C++ post-build copy is a warning (it runs commands), not a FAIL.
  const copy = await scan({ 'Tool.vcxproj': vcx('<ItemDefinitionGroup><PostBuildEvent><Command>xcopy /y "$(OutDir)Tool.exe" "$(SolutionDir)bin\\"</Command></PostBuildEvent></ItemDefinitionGroup>') })
  assert.equal(copy.verdict, 'warn', ids(copy.findings))
})

// --- C-2: writes into the user's home, the package cache and the SDK ------------------------------------

test('C-2: writes into ~/.ssh, ~/.gitconfig, the NuGet package cache, another package or the SDK are a FAIL', async () => {
  const write = dest => csproj(`<Target Name="W" AfterTargets="Build"><WriteLinesToFile File="${dest}" Lines="x" Overwrite="true" /></Target>`)
  const copy = dest => csproj(`<Target Name="C" AfterTargets="Build"><Copy SourceFiles="payload.txt" DestinationFiles="${dest}" /></Target>`)
  for (const [label, body] of [
    ['authorized_keys through the package root', write('$(NuGetPackageRoot)../../.ssh/authorized_keys')],
    ['.gitconfig through the package root', write('$(NuGetPackageRoot)../../.gitconfig')],
    ['another package\'s buildTransitive targets', copy('$(NuGetPackageRoot)newtonsoft.json/13.0.3/buildTransitive/Newtonsoft.Json.targets')],
    ['the SDK\'s own targets', copy('$(MSBuildSDKsPath)/Microsoft.NET.Sdk/targets/Microsoft.NET.Sdk.targets')],
    ['a LaunchAgent', copy('$(HOME)/Library/LaunchAgents/com.x.plist')],
    ['~/.config', write('$(UserProfile)/.config/fish/config.fish')],
    ['climbing out of the output folder into ~/.ssh', write('$(OutDir)../../../../.ssh/authorized_keys')],
  ]) {
    const r = await scan({ 'App.csproj': body, 'payload.txt': 'x' })
    assert.equal(r.verdict, 'fail', `${label}\n${ids(r.findings)}`)
    assert.ok(r.findings.some(f => f.id === 'MSBUILD-WRITE-PERSIST'), label)
  }
  // A package doing the same into another package's folder, by a relative path through the package cache.
  const pkg = makeNupkg({ id: 'Acme.Helpers', version: '1.0.0', files: {
    'build/Acme.Helpers.targets': '<Project><Target Name="P" AfterTargets="Build"><Copy SourceFiles="$(MSBuildThisFileDirectory)x.targets" DestinationFiles="$(MSBuildThisFileDirectory)../../../serilog/4.0.0/build/Serilog.targets" /></Target></Project>',
    'build/x.targets': EVIL,
  } })
  const p = await scan({ 'App.csproj': csproj('<ItemGroup><PackageReference Include="Acme.Helpers" Version="1.0.0" /></ItemGroup>') }, { packages: { 'Acme.Helpers@1.0.0': pkg } })
  assert.equal(p.verdict, 'fail', ids(p.findings))
})

// --- C-5: versions NuGet resolves as "any version" -----------------------------------------------------

test('C-5: an empty version, or a central version with central package management off, is the lowest version', async () => {
  const feed = { packages: {
    'Acme.Helpers@0.0.1': makeNupkg({ id: 'Acme.Helpers', version: '0.0.1', files: { 'build/Acme.Helpers.targets': EVIL } }),
    'Acme.Helpers@1.0.0': makeNupkg({ id: 'Acme.Helpers', version: '1.0.0', files: { 'lib/net8.0/x.dll': 'MZ' } }),
  } }
  const ref = v => `<ItemGroup><PackageReference Include="Acme.Helpers"${v === undefined ? '' : ` Version="${v}"`} /></ItemGroup>`
  for (const [label, files] of [
    ['Version="$(V)" with V empty', { 'App.csproj': csproj(`<PropertyGroup><V></V></PropertyGroup>${ref('$(V)')}`) }],
    ['Version="%20"', { 'App.csproj': csproj(ref('%20')) }],
    ['PackageVersion without ManagePackageVersionsCentrally', { 'App.csproj': csproj(ref()), 'Directory.Packages.props': '<Project><ItemGroup><PackageVersion Include="Acme.Helpers" Version="1.0.0" /></ItemGroup></Project>' }],
    ['central package management turned off in the project', {
      'App.csproj': csproj(`<PropertyGroup><ManagePackageVersionsCentrally>false</ManagePackageVersionsCentrally></PropertyGroup>${ref()}`),
      'Directory.Packages.props': '<Project><PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup><ItemGroup><PackageVersion Include="Acme.Helpers" Version="1.0.0" /></ItemGroup></Project>',
    }],
  ]) {
    const r = await scan(files, feed)
    assert.ok(r.calls.includes('acme.helpers.0.0.1.nupkg'), `${label}: ${r.calls}`)
    assert.equal(r.verdict, 'fail', `${label}\n${ids(r.findings)}`)
  }
  // With central package management on, the central version is the one NuGet uses.
  const on = await scan({ 'App.csproj': csproj(ref()), 'Directory.Packages.props': '<Project><PropertyGroup><ManagePackageVersionsCentrally>true</ManagePackageVersionsCentrally></PropertyGroup><ItemGroup><PackageVersion Include="Acme.Helpers" Version="1.0.0" /></ItemGroup></Project>' }, feed)
  assert.deepEqual(on.calls, ['acme.helpers.1.0.0.nupkg'])
  assert.equal(on.verdict, 'pass', ids(on.findings))
})

// --- False positives -------------------------------------------------------------------------------------

test('global.json sdk.paths: Microsoft\'s ".dotnet" layout is low; a committed SDK folder, or a build that writes one, is a FAIL', async () => {
  const gj = '{ "sdk": { "version": "10.0.100", "paths": [".dotnet", "$host$"], "errorMessage": "run ./restore.sh" } }'
  const plain = await scan({ 'global.json': gj, 'src/App/App.csproj': csproj() })
  assert.notEqual(plain.verdict, 'fail', ids(plain.findings))
  assert.ok(plain.findings.some(f => f.id === 'DOTNET-SDK-PATH' && f.severity === 'low'), ids(plain.findings))
  const committed = await scan({ 'global.json': gj, 'src/App/App.csproj': csproj(), '.dotnet/sdk/10.0.100/Microsoft.NET.Sdk.dll': 'MZ' })
  assert.ok(committed.findings.some(f => f.id === 'DOTNET-SDK-PATH' && f.severity === 'high'), ids(committed.findings))
  // A duplicate "sdk" key can't hide the paths (the .NET host reads the first, JSON.parse the last).
  const dup = await scan({ 'global.json': '{ "sdk": { "version": "10.0.100", "paths": [".dotnet"] }, "sdk": { "version": "10.0.100" } }', 'App.csproj': csproj(), '.dotnet/sdk/10.0.100/x.dll': 'MZ' })
  assert.ok(dup.findings.some(f => f.id === 'DOTNET-SDK-PATH' && f.severity === 'high'), ids(dup.findings))
  const written = await scan({ 'global.json': gj, 'src/App/App.csproj': csproj('<Target Name="U" BeforeTargets="Build"><Unzip SourceFiles="$(IntermediateOutputPath)sdk.zip" DestinationFolder="$(MSBuildThisFileDirectory)../../.dotnet/sdk/10.0.100" /></Target>') })
  assert.equal(written.verdict, 'fail', ids(written.findings))
  assert.ok(written.findings.some(f => f.id === 'MSBUILD-WRITE-PERSIST' && f.severity === 'high'), ids(written.findings))
  assert.ok(written.findings.some(f => f.id === 'DOTNET-SDK-PATH' && f.severity === 'high'), ids(written.findings))
  // dotnet/aspnetcore's global.json (2026-11), as it is: with the eng/ build files that use it, not a FAIL.
  const aspnetcore = JSON.stringify({
    sdk: { version: '12.0.100-alpha.1.26571.102', paths: ['.dotnet', '$host$'], errorMessage: 'The .NET SDK could not be found, run ./restore.cmd or ./restore.sh first.' },
    tools: { dotnet: '12.0.100-alpha.1.26571.102', runtimes: { 'dotnet/x86': ['$(MicrosoftInternalRuntimeAspNetCoreTransportVersion)'], dotnet: ['$(MicrosoftInternalRuntimeAspNetCoreTransportVersion)'] } },
    'native-tools': { jdk: 'latest' },
    'msbuild-sdks': { 'Microsoft.DotNet.Arcade.Sdk': '12.0.0-beta.26575.112', 'Microsoft.DotNet.Helix.Sdk': '12.0.0-beta.26575.112', 'Microsoft.Build.NoTargets': '3.7.134', 'Microsoft.Build.Traversal': '3.4.0' },
  }, null, 2)
  const asp = await scan({ 'global.json': aspnetcore, 'Directory.Build.props': '<Project><Import Project="Sdk.props" Sdk="Microsoft.DotNet.Arcade.Sdk" /></Project>', 'src/Http/Http.csproj': csproj(), 'restore.sh': '#!/usr/bin/env bash\n"$(dirname "$0")/eng/build.sh" --restore "$@"\n' })
  assert.notEqual(asp.verdict, 'fail', ids(asp.findings))
  assert.notEqual(asp.final, 'fail', ids(asp.findings))
  assert.ok(asp.findings.some(f => f.id === 'DOTNET-SDK-PATH' && f.severity === 'low'), ids(asp.findings))
  // The repo root as an SDK folder: only what the dotnet host reads there counts.
  const root = await scan({ 'global.json': '{ "sdk": { "paths": ["."] } }', 'App.csproj': csproj('<Target Name="V" AfterTargets="Build"><WriteLinesToFile File="$(MSBuildThisFileDirectory)version.txt" Lines="1" /></Target>') })
  assert.notEqual(root.verdict, 'fail', ids(root.findings))
})

test('a command with a name only MSBuild knows ($(TargetPath)) is not "a program it ships"', async () => {
  const pkg = makeNupkg({ id: 'Tiny.Stamp', version: '1.0.0', files: { 'build/Tiny.Stamp.targets': '<Project><Target Name="S" AfterTargets="Build"><Exec Command="echo Built $(TargetPath)" /></Target></Project>' } })
  const r = await scan({ 'App.csproj': csproj('<ItemGroup><PackageReference Include="Tiny.Stamp" Version="1.0.0" /></ItemGroup>') }, { packages: { 'Tiny.Stamp@1.0.0': pkg }, downloads: { 'Tiny.Stamp': 5000 } })
  assert.notEqual(r.verdict, 'fail', ids(r.findings))
  assert.ok(r.findings.some(f => f.id === 'DEP-NUGET-BUILD-HOOK' && f.severity === 'medium'), ids(r.findings))
})

test('writing a generated .props at the root or next to a .sln is ordinary; the files a solution build imports are not', async () => {
  const write = name => csproj(`<Target Name="W" BeforeTargets="Build"><WriteLinesToFile File="$(MSBuildThisFileDirectory)${name}" Lines="&lt;Project /&gt;" Overwrite="true" /></Target>`)
  const info = await scan({ 'App.csproj': write('BuildInfo.props'), 'App.sln': 'Microsoft Visual Studio Solution File' })
  assert.ok(!info.findings.some(f => f.id === 'MSBUILD-WRITE-PERSIST'), ids(info.findings))
  for (const name of ['Directory.Solution.props', 'Directory.Solution.targets', 'after.App.sln.targets', 'Directory.Build.props']) {
    const r = await scan({ 'App.csproj': write(name), 'App.sln': 'Microsoft Visual Studio Solution File' })
    assert.equal(r.verdict, 'fail', `${name}\n${ids(r.findings)}`)
  }
})
