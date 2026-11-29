// GitHub Codespaces sandbox runtime: a throwaway cloud VM, for people without Docker or Podman.
//
// Where the Codespace is created FROM matters as much as the Codespace itself. Creating it from the
// suspect repo would run that repo's devcontainer.json (postCreateCommand and friends) at creation
// time, with a GitHub token in the environment. So it is created from git-bouncer's own repo, using
// .devcontainer/sandbox/devcontainer.json (a pinned image with no lifecycle commands). The scanner is
// copied in with `gh codespace cp` (literal paths, never --expand), the scanner starts from an empty
// environment plus PATH and HOME (so the Codespace's GITHUB_TOKEN and friends never reach it; its child
// processes get the scanner's own minimal environment as in the container), and the Codespace is deleted
// afterwards. Codespaces left behind by a crashed or interrupted run are swept on the next run.
//
// Unlike the local runtimes, the scanner runs directly in the throwaway VM, not inside the hardened
// container. Nothing from the scanned repo is executed there either; THREAT_MODEL.md (T9) says what that
// VM holds and how it is kept from the scanner.
//
// Cost: it uses your account's Codespaces allowance (personal accounts get a free monthly quota).

import { readdir, readFile } from 'node:fs/promises'
import path from 'node:path'
import { run, which } from '../proc.js'
import { SANDBOX_DIR } from './container.js'

// Same osv-scanner pins as sandbox/Dockerfile; a unit test keeps them in sync.
export const OSV = Object.freeze({
  version: '2.7.1',
  sha256: { amd64: 'fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8', arm64: '983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81' },
})

export const SANDBOX_REPO = 'ylove/git-bouncer'
export const DEVCONTAINER = '.devcontainer/sandbox/devcontainer.json'

/** Quote one argument for a POSIX shell. Every value passed over ssh goes through this. */
export function shQuote(value) {
  return `'${String(value).replace(/'/g, "'\\''")}'`
}

/**
 * A shell script that writes the scanner's files into $HOME/bouncer/scanner, each as base64, to be fed to
 * `sh -s` over ssh. (`gh codespace cp` needs scp in the Codespace, which a small image doesn't have.) The
 * files are git-bouncer's own, from the installed package; names are quoted, contents are base64 only.
 */
export async function scannerCopyScript(scannerDir) {
  const lines = ['set -eu', 'rm -rf "$HOME/bouncer/scanner"', 'mkdir -p "$HOME/bouncer/scanner"']
  const entries = await readdir(scannerDir, { recursive: true, withFileTypes: true })
  const files = entries.filter(e => e.isFile()).map(e => path.relative(scannerDir, path.join(e.parentPath ?? e.path, e.name)).split(path.sep).join('/')).sort()
  for (const rel of files) {
    if (!/^[A-Za-z0-9._/-]+$/.test(rel) || rel.split('/').includes('..')) throw new Error(`unexpected scanner file name: ${rel}`)
    const data = (await readFile(path.join(scannerDir, rel))).toString('base64')
    lines.push(`mkdir -p "$HOME/bouncer/scanner/"${shQuote(path.posix.dirname(rel))}`)
    lines.push(`base64 -d > "$HOME/bouncer/scanner/"${shQuote(rel)} <<'BOUNCER_EOF'`)
    for (let i = 0; i < data.length; i += 76) lines.push(data.slice(i, i + 76))
    lines.push('BOUNCER_EOF')
  }
  return `${lines.join('\n')}\n`
}

/** Commands run inside the Codespace. All constants, except the quoted, already-validated scan inputs. */
export function setupScript() {
  return [
    'set -eu',
    'rm -rf "$HOME/bouncer" && mkdir -p "$HOME/bouncer/work"',
    'case "$(uname -m)" in',
    `  x86_64) a=amd64; s=${OSV.sha256.amd64} ;;`,
    `  aarch64|arm64) a=arm64; s=${OSV.sha256.arm64} ;;`,
    '  *) echo "unsupported architecture" >&2; exit 1 ;;',
    'esac',
    `curl -fsSL --proto '=https' --tlsv1.2 -o "$HOME/bouncer/osv-scanner" "https://github.com/google/osv-scanner/releases/download/v${OSV.version}/osv-scanner_linux_$a"`,
    'echo "$s  $HOME/bouncer/osv-scanner" | sha256sum -c - >/dev/null',
    'chmod 0755 "$HOME/bouncer/osv-scanner"',
    ': > "$HOME/bouncer/osv-scanner.toml"',
  ].join('\n')
}

/**
 * The scan, as one shell command for `gh codespace ssh`. `env -i` starts the scanner with nothing but
 * PATH, HOME and a locale: no GITHUB_TOKEN, GH_TOKEN, GITHUB_CODESPACE_TOKEN, askpass or git settings from
 * the Codespace. The nonce isn't in here: it goes in on stdin, so it never appears in a process listing.
 */
export function scanCommand({ url, ref }) {
  const args = [
    'env', '-i', 'PATH="$PATH"', 'HOME="$HOME"', 'LANG=C.UTF-8',
    'node', '"$HOME/bouncer/scanner/main.js"',
    '--url', shQuote(url), '--nonce-stdin',
    ...(ref ? ['--ref', shQuote(ref)] : []),
    '--dir', '"$HOME/bouncer/work/repo"',
    '--osv', '"$HOME/bouncer/osv-scanner"',
    '--osv-config', '"$HOME/bouncer/osv-scanner.toml"',
  ]
  return args.join(' ')
}

export const DISPLAY_NAME = 'git-bouncer sandbox'

export function createArgs({ branch = 'main', machine = 'basicLinux32gb' } = {}) {
  return ['codespace', 'create', '--repo', SANDBOX_REPO, '--branch', branch, '--devcontainer-path', DEVCONTAINER,
    ...(machine ? ['--machine', machine] : []), '--idle-timeout', '10m', '--retention-period', '1h',
    '--display-name', DISPLAY_NAME, '--default-permissions']
}

/**
 * @param {{exec?: typeof run, onLog?: (s: string) => void, branch?: string}} [opts]
 *   exec: replaces running `gh` (tests); with the real one, gh is found on trusted PATH folders only
 */
export function createCodespaceRuntime({ exec = run, onLog = () => {}, branch = process.env.BOUNCER_CODESPACE_BRANCH || 'main', startTimeoutMs = 10 * 60_000, pollMs = 10_000, sleep = ms => new Promise(r => setTimeout(r, ms)), now = Date.now } = {}) {
  // BOUNCER_CODESPACE_BRANCH lets maintainers test a PR's sandbox config; it can only pick a branch of
  // git-bouncer's own repo, never a different repo.
  if (!/^[A-Za-z0-9._/-]{1,100}$/.test(branch) || branch.startsWith('-')) throw new Error('invalid BOUNCER_CODESPACE_BRANCH')
  // The real gh is looked up the way git and npm are (never from the current folder, which may be the
  // repo being checked: on Windows that folder is searched before PATH).
  let ghBin = exec === run ? undefined : 'gh'
  const gh = async (args, o = {}) => {
    ghBin ??= (await which('gh')) ?? null
    if (!ghBin) return { code: -1, stdout: '', stderr: 'gh not found', error: Object.assign(new Error('gh not found'), { code: 'ENOENT' }) }
    return exec(ghBin, args, { timeoutMs: 10 * 60_000, ...o })
  }
  const ssh = (name, command, o) => gh(['codespace', 'ssh', '--codespace', name, '--', command], o)
  /**
   * `gh codespace create` can return while the Codespace is still being provisioned, and ssh gives up
   * waiting long before a large image is ready. Poll its state (GitHub's API) until it is Available.
   */
  const waitUntilAvailable = async name => {
    const deadline = now() + startTimeoutMs
    for (let tries = 0; ; tries++) {
      const r = await gh(['api', `user/codespaces/${name}`, '--jq', '.state'], { timeoutMs: 30_000 })
      const state = r.code === 0 ? r.stdout.trim() : ''
      if (state === 'Available') return
      if (/^(Failed|Shutdown|ShuttingDown|Deleted|Unavailable)$/.test(state)) throw new Error(`the Codespace did not start (state: ${state})`)
      if (now() >= deadline) throw new Error(`the Codespace did not start within ${Math.round(startTimeoutMs / 60_000)} minutes (last state: ${state || 'unknown'})`)
      if (tries % 3 === 0) onLog(`Waiting for the Codespace to start (${state || 'checking'})...`)
      await sleep(pollMs)
    }
  }

  return {
    name: 'codespace',

    async available() {
      const status = await gh(['auth', 'status'], { timeoutMs: 20_000 })
      if (status.error && status.error.code === 'ENOENT') return { ok: false, reason: 'the GitHub CLI (gh) is not installed' }
      if (status.code !== 0) return { ok: false, reason: 'gh is not signed in (run: gh auth login)' }
      const probe = await gh(['api', 'user/codespaces?per_page=1'], { timeoutMs: 20_000 })
      if (probe.code === 0) return { ok: true }
      if (/codespace/.test(probe.stderr) && /scope/.test(probe.stderr)) {
        return { ok: false, reason: 'gh needs the "codespace" permission (run: gh auth refresh -h github.com -s codespace)' }
      }
      return { ok: false, reason: 'GitHub Codespaces is not available for this account' }
    },

    async ensureImage() { return null },

    /**
     * Delete git-bouncer sandbox Codespaces a crashed or interrupted run left behind: ours only (created
     * from ylove/git-bouncer with our display name) and older than two hours, so a scan running in another
     * terminal is never touched. (Each also has a one-hour retention period and a ten-minute idle timeout.)
     */
    async sweepStale(now = Date.now()) {
      const ls = await gh(['codespace', 'list', '--json', 'name,displayName,repository,createdAt', '--limit', '100'], { timeoutMs: 60_000 })
      if (ls.code !== 0) return 0
      let list
      try { list = JSON.parse(ls.stdout) } catch { return 0 }
      let n = 0
      for (const c of Array.isArray(list) ? list : []) {
        const t = Date.parse(c?.createdAt)
        if (c?.displayName === DISPLAY_NAME && c?.repository === SANDBOX_REPO && /^[A-Za-z0-9-]{1,90}$/.test(c?.name || '') && Number.isFinite(t) && now - t > 2 * 3600_000) {
          await gh(['codespace', 'delete', '--codespace', c.name, '--force'], { timeoutMs: 2 * 60_000 }); n++
        }
      }
      return n
    },

    async scan({ url, ref, nonce, onSession = () => {} }) {
      onLog('Creating a throwaway Codespace from git-bouncer\'s own sandbox config (about a minute)...')
      let created = await gh(createArgs({ branch }))
      if (created.code !== 0 && /machine/i.test(created.stderr)) created = await gh(createArgs({ branch, machine: null }))
      const name = created.stdout.trim().split('\n').pop()
      if (created.code !== 0 || !/^[A-Za-z0-9-]{1,90}$/.test(name || '')) {
        throw new Error(`could not create a Codespace: ${created.stderr.trim().split('\n').pop() || 'unknown error'}`)
      }
      const session = { engine: 'codespace', name }
      onSession(session) // registered at once, so an interrupt deletes the Codespace
      try {
        await waitUntilAvailable(name)
        const setup = await ssh(name, setupScript(), { timeoutMs: 5 * 60_000 })
        if (setup.code !== 0) throw new Error(`could not prepare the Codespace: ${setup.stderr.trim().split('\n').pop()}`)
        const cp = await ssh(name, 'sh -s', { timeoutMs: 5 * 60_000, input: await scannerCopyScript(path.join(SANDBOX_DIR, 'scanner')) })
        if (cp.code !== 0) throw new Error(`could not copy the scanner into the Codespace: ${cp.stderr.trim().split('\n').pop()}`)
        const r = await ssh(name, scanCommand({ url, ref }), { timeoutMs: 30 * 60_000, input: `${nonce}\n`, onStderr: s => onLog(s.trimEnd()) })
        return { reportText: r.stdout, exitCode: r.code, timedOut: r.timedOut, session }
      } catch (e) {
        e.session = session
        throw e
      }
    },

    async readFile(session, relPath, maxBytes = 50 * 1024 * 1024) {
      if (!/^[A-Za-z0-9._-]+$/.test(relPath)) throw new Error('readFile only reads plain file names in the repo root')
      const r = await ssh(session.name, `cat -- "$HOME/bouncer/work/repo/"${shQuote(relPath)}`, { timeoutMs: 2 * 60_000, maxStdout: maxBytes })
      return r.code === 0 && !r.truncated ? r.stdout : null
    },

    async destroy(session) {
      if (!session) return
      const r = await gh(['codespace', 'delete', '--codespace', session.name, '--force'], { timeoutMs: 2 * 60_000 })
      if (r.code !== 0) {
        // A Codespace left running uses the account's allowance: say so, with the command to remove it.
        onLog(`Could not delete the Codespace ${session.name}. Delete it yourself with: gh codespace delete --codespace ${session.name}`)
        throw new Error(`could not delete the Codespace ${session.name}`)
      }
    },

    describe() { return 'a throwaway GitHub Codespace (uses your Codespaces allowance)' },
  }
}
