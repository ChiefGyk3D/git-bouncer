// A stand-in for a command-line tool (osv-scanner, npm) in unit tests: a tiny shell script that records
// the arguments of every call, and what the current folder held at that moment, then answers with
// canned output chosen by the first argument. Generated at test time in a temp folder, never committed.
// POSIX only (it is a #!/bin/sh script); callers skip on Windows.

import { mkdtemp, writeFile, readFile, chmod, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import path from 'node:path'

const q = s => `'${String(s).replace(/'/g, "'\\''")}'`

/**
 * @param {string} name  file name of the fake program
 * @param {Record<string, {stdout?: string, exitCode?: number, writeFile?: [string, string]}>} answers
 *   keyed by the first argument ("ci", "audit", ...); "*" is the default. writeFile: [name, content]
 *   is written into the current folder, the way `npm install` writes package-lock.json.
 */
export async function fakeTool(name, answers = {}) {
  const dir = await mkdtemp(path.join(tmpdir(), `bouncer-fake-${name}-`))
  const bin = path.join(dir, name)
  const argsFile = path.join(dir, 'args.txt')
  const lsFile = path.join(dir, 'ls.txt')
  const lines = ['#!/bin/sh', `printf '%s\\n' "$@" >> ${q(argsFile)}`, `echo '=====' >> ${q(argsFile)}`,
    `ls -a >> ${q(lsFile)}`, `echo '=====' >> ${q(lsFile)}`, 'case "$1" in']
  let i = 0
  for (const [first, a] of Object.entries(answers)) {
    const out = path.join(dir, `out-${i}.txt`)
    await writeFile(out, a.stdout ?? '')
    const body = [`cat ${q(out)}`]
    if (a.writeFile) {
      const src = path.join(dir, `write-${i}.txt`)
      await writeFile(src, a.writeFile[1])
      body.unshift(`cat ${q(src)} > ${q(a.writeFile[0])}`)
    }
    lines.push(`  ${first === '*' ? '*' : q(first)}) ${body.join('; ')}; exit ${a.exitCode ?? 0} ;;`)
    i++
  }
  lines.push('esac', 'exit 0', '')
  await writeFile(bin, lines.join('\n'))
  await chmod(bin, 0o755)
  const split = text => text.split('=====\n').filter(Boolean).map(c => c.split('\n').filter(Boolean))
  return {
    bin,
    /** Every invocation's argument list. */
    calls: async () => split(await readFile(argsFile, 'utf8').catch(() => '')),
    /** What `ls -a` showed in the current folder at each invocation. */
    listings: async () => split(await readFile(lsFile, 'utf8').catch(() => '')),
    cleanup: () => rm(dir, { recursive: true, force: true }),
  }
}
