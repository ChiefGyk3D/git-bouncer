// `bouncer doctor`: what can git-bouncer use on this machine?

import { createContainerRuntime } from '../runtimes/container.js'
import { createCodespaceRuntime } from '../runtimes/codespace.js'
import { has } from '../proc.js'
import { snykReady } from '../snyk.js'
import { EXIT } from '../verdict.js'

export async function doctor({ out, codespace = () => createCodespaceRuntime() }) {
  out.line(out.c.bold('Sandbox runtimes'))
  let any = false
  for (const engine of ['docker', 'podman']) {
    const a = await createContainerRuntime(engine).available()
    any ||= a.ok
    out.line(`  ${a.ok ? out.c.green('✔') : out.c.dim('·')} ${engine.padEnd(9)} ${a.ok ? `ready (engine ${a.version})` : a.reason}`)
  }
  // A GitHub Codespace is the fallback when there's no local engine: offered only with a yes, because it
  // uses your account's Codespaces allowance.
  let cs
  try { cs = await codespace().available() } catch (err) { cs = { ok: false, reason: String(err?.message ?? err) } }
  out.line(`  ${cs.ok ? out.c.green('✔') : out.c.dim('·')} ${'codespace'.padEnd(9)} ${cs.ok ? 'ready (a fallback: asked for first, uses your Codespaces allowance)' : cs.reason}`)
  out.line()
  out.line(out.c.bold('Optional extras'))
  out.line(`  ${await has('gh') ? out.c.green('✔') : out.c.dim('·')} gh        ${await has('gh') ? 'installed (GitHub API look-ups use your login)' : 'not installed (ID check uses the anonymous GitHub API)'}`)
  const snyk = await has('snyk')
  out.line(`  ${snyk && await snykReady() ? out.c.green('✔') : out.c.dim('·')} snyk      ${snyk ? (await snykReady() ? 'signed in (offered after the pat-down)' : 'installed but not signed in') : 'not installed (optional)'}`)
  out.line()
  out.line(any ? 'Ready. Try: bouncer scan https://github.com/octocat/Hello-World'
    : cs.ok ? 'No local engine: git-bouncer will offer a throwaway Codespace (try: bouncer scan https://github.com/octocat/Hello-World). Podman or Docker keeps it all on this machine.'
      : 'No sandbox runtime yet. Install Podman (free, open source, no account) or Docker.')
  return any ? EXIT.PASS : EXIT.ERROR
}
