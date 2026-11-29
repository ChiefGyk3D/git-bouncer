// GitHub Codespaces sandbox runtime: a throwaway cloud VM, for people without Docker or Podman.
//
// Where the Codespace is created FROM matters as much as the Codespace itself. Creating it from the
// suspect repo would run that repo's devcontainer.json (postCreateCommand and friends) at creation
// time, with a GitHub token in the environment. So it is created from git-bouncer's own repo, using
// .devcontainer/sandbox/devcontainer.json (a pinned image with no lifecycle commands), and only when that
// file on GitHub is byte for byte the one this version was released with (DEVCONTAINER_SHA256). The
// scanner is copied in over ssh as base64, the scanner starts from an empty
// environment plus PATH and HOME (so the Codespace's GITHUB_TOKEN and friends never reach it; its child
// processes get the scanner's own minimal environment as in the container), and the Codespace is deleted
// afterwards. Codespaces left behind by a crashed or interrupted run are swept on the next run.
//
// Unlike the local runtimes, the scanner runs directly in the throwaway VM, not inside the hardened
// container. Nothing from the scanned repo is executed there either; THREAT_MODEL.md (T9) says what that
// VM holds and how it is kept from the scanner.
//
// Cost: it uses your account's Codespaces allowance (personal accounts get a free monthly quota).

import { createHash, randomBytes } from 'node:crypto'
import { readdir, readFile } from 'node:fs/promises'
import path from 'node:path'
import { run, which } from '../proc.js'
import { SANDBOX_DIR } from './container.js'

// Same osv-scanner pins as sandbox/Dockerfile; a unit test keeps them in sync.
export const OSV = Object.freeze({
  version: '2.7.1',
  sha256: { amd64: 'fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8', arm64: '983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81' },
})

const clip = s => String(s || '').trim().split('\n').pop().slice(0, 120)

export const SANDBOX_REPO = 'ylove/git-bouncer'
export const DEVCONTAINER = '.devcontainer/sandbox/devcontainer.json'
// SHA-256 of DEVCONTAINER as released with this version (a unit test keeps it equal to the file). The file
// on GitHub is checked against it before every Codespace is created, so a change to the repo's branch can't
// change the sandbox of versions already installed.
export const DEVCONTAINER_SHA256 = 'a449b4afa1f33a1fa806d06956dbe10a270dc72b9b22b9304fd22dd49f4dd4fe'

/**
 * A branch of git-bouncer's own repo that BOUNCER_CODESPACE_BRANCH may name (for maintainers testing a PR's
 * sandbox config): a plain branch name, not a ref path, a commit ID or anything with .. in it.
 */
export function validBranch(b) {
  return typeof b === 'string' && /^[A-Za-z0-9._/-]{1,100}$/.test(b) && !/^[-/]|\/$|\.\.|\/\/|\.lock$|^refs\/|^[0-9a-f]{40}$/i.test(b)
}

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

// Every run's Codespace is named DISPLAY_NAME plus a random run ID, so an interrupted run can find (and
// delete) its own Codespace even before `gh codespace create` has said its name.
export const DISPLAY_NAME = 'git-bouncer sandbox'
export const runDisplayName = () => `${DISPLAY_NAME} ${randomBytes(4).toString('hex')}`

export function createArgs({ branch = 'main', machine = 'basicLinux32gb', displayName = DISPLAY_NAME } = {}) {
  return ['codespace', 'create', '--repo', SANDBOX_REPO, '--branch', branch, '--devcontainer-path', DEVCONTAINER,
    ...(machine ? ['--machine', machine] : []), '--idle-timeout', '10m', '--retention-period', '1h',
    '--display-name', displayName, '--default-permissions']
}

// ssh options for every session: no agent, X11 or port forwarding and no local commands, whatever the
// user's ~/.ssh/config says (gh runs the system ssh, which reads it). A forwarded agent would put the
// user's SSH keys within reach of anything in the VM.
export const SSH_OPTIONS = ['-a', '-x', '-T', '-o', 'ClearAllForwardings=yes', '-o', 'PermitLocalCommand=no']

/**
 * @param {{exec?: typeof run, onLog?: (s: string) => void, branch?: string}} [opts]
 *   exec: replaces running `gh` (tests); with the real one, gh is found on trusted PATH folders only
 */
export function createCodespaceRuntime({ exec = run, onLog = () => {}, branch = process.env.BOUNCER_CODESPACE_BRANCH || 'main', startTimeoutMs = 10 * 60_000, pollMs = 10_000, sleep = ms => new Promise(r => setTimeout(r, ms)), now = Date.now } = {}) {
  // BOUNCER_CODESPACE_BRANCH lets maintainers test a PR's sandbox config; it can only pick a branch of
  // git-bouncer's own repo, and the config there must still match DEVCONTAINER_SHA256. A bad value makes
  // this runtime unavailable (with the reason), never a crash of the whole command.
  const branchProblem = validBranch(branch) ? null : `BOUNCER_CODESPACE_BRANCH is not a plain branch name (${String(branch).slice(0, 40)})`
  // The real gh is looked up the way git and npm are (never from the current folder, which may be the
  // repo being checked: on Windows that folder is searched before PATH).
  let ghBin = exec === run ? undefined : 'gh'
  const gh = async (args, o = {}) => {
    ghBin ??= (await which('gh', process.env, { exts: ['.EXE', '.COM'] })) ?? null // never a .cmd/.bat shim
    if (!ghBin) return { code: -1, stdout: '', stderr: 'gh not found', error: Object.assign(new Error('gh not found'), { code: 'ENOENT' }) }
    return exec(ghBin, args, { timeoutMs: 10 * 60_000, ...o })
  }
  const ssh = (name, command, o) => gh(['codespace', 'ssh', '--codespace', name, '--', ...SSH_OPTIONS, command], o)
  /** The commit the branch points at now (a Codespace is created from the branch head). */
  const headSha = async () => {
    const r = await gh(['api', `repos/${SANDBOX_REPO}/commits/${encodeURIComponent(branch)}`, '--jq', '.sha'], { timeoutMs: 30_000 })
    const sha = r.code === 0 ? r.stdout.trim() : ''
    if (!/^[0-9a-f]{40}$/.test(sha)) throw new Error(`could not look up branch ${branch} of ${SANDBOX_REPO} on GitHub, so no Codespace was created`)
    return sha
  }
  /** The sandbox config at that commit must be exactly the one this version was released with. */
  const verifyConfig = async sha => {
    const r = await gh(['api', `repos/${SANDBOX_REPO}/contents/${DEVCONTAINER}?ref=${sha}`, '--jq', '.content'], { timeoutMs: 30_000 })
    const got = r.code === 0 ? createHash('sha256').update(Buffer.from(r.stdout.replace(/\s+/g, ''), 'base64')).digest('hex') : null
    if (got !== DEVCONTAINER_SHA256) {
      throw new Error(`the sandbox config on GitHub (${SANDBOX_REPO}, branch ${branch}) is not the one this version of git-bouncer was released with, so no Codespace was created. Update git-bouncer, or use Docker or Podman.`)
    }
  }
  /** Our run's Codespace, found by its display name (when create was interrupted before naming it). */
  const findByDisplayName = async displayName => {
    const ls = await gh(['codespace', 'list', '--json', 'name,displayName,repository', '--limit', '100'], { timeoutMs: 60_000 })
    if (ls.code !== 0) return null
    try {
      const hit = JSON.parse(ls.stdout).find(c => c?.displayName === displayName && c?.repository === SANDBOX_REPO && /^[A-Za-z0-9-]{1,90}$/.test(c?.name || ''))
      return hit ? hit.name : null
    } catch { return null }
  }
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
      if (branchProblem) return { ok: false, reason: branchProblem }
      const status = await gh(['auth', 'status'], { timeoutMs: 20_000 })
      if (status.error && status.error.code === 'ENOENT') return { ok: false, reason: 'the GitHub CLI (gh) is not installed' }
      if (status.code !== 0) return { ok: false, reason: 'gh is not signed in (run: gh auth login)' }
      const probe = await gh(['api', 'user/codespaces?per_page=1'], { timeoutMs: 20_000 })
      if (probe.code === 0) {
        // A Codespace created from git-bouncer's repo holds a token with the creator's access to it. For
        // someone who can push there, an exploited scanner could change the sandbox everyone else uses.
        const push = await gh(['api', `repos/${SANDBOX_REPO}`, '--jq', '.permissions.push'], { timeoutMs: 20_000 })
        const canPush = push.code === 0 ? push.stdout.trim() : ''
        if (canPush !== 'true' && canPush !== 'false' && process.env.BOUNCER_CODESPACE_ALLOW_MAINTAINER !== '1') {
          // Fail closed: without an answer, this could be a maintainer's account.
          return { ok: false, reason: `could not check your access to ${SANDBOX_REPO} on GitHub (${clip(push.stderr) || 'no answer'})` }
        }
        if (canPush === 'true' && process.env.BOUNCER_CODESPACE_ALLOW_MAINTAINER !== '1') {
          return { ok: false, reason: `you can push to ${SANDBOX_REPO}, so a Codespace created from it would hold a token that can change git-bouncer itself (use Docker or Podman, or set BOUNCER_CODESPACE_ALLOW_MAINTAINER=1 to test it anyway)` }
        }
        return { ok: true }
      }
      if (/codespace/.test(probe.stderr) && /scope/.test(probe.stderr)) {
        return { ok: false, reason: 'gh needs the "codespace" permission (run: gh auth refresh -h github.com -s codespace)' }
      }
      return { ok: false, reason: 'GitHub Codespaces is not available for this account' }
    },

    async ensureImage() { return null },

    /**
     * Delete git-bouncer sandbox Codespaces a crashed or interrupted run left behind: ours only (created
     * from ylove/git-bouncer, named DISPLAY_NAME or DISPLAY_NAME plus a run ID), no longer running (one in
     * use, by a scan in another terminal or one kept for inspection, is Available and never touched), and
     * created over fifteen minutes ago. (Each also has a ten-minute idle timeout and a one-hour retention.)
     */
    async sweepStale(now = Date.now()) {
      const ls = await gh(['codespace', 'list', '--json', 'name,displayName,repository,createdAt,state', '--limit', '100'], { timeoutMs: 60_000 })
      if (ls.code !== 0) return 0
      let list
      try { list = JSON.parse(ls.stdout) } catch { return 0 }
      let n = 0
      for (const c of Array.isArray(list) ? list : []) {
        const t = Date.parse(c?.createdAt)
        const ours = typeof c?.displayName === 'string' && (c.displayName === DISPLAY_NAME || /^git-bouncer sandbox [0-9a-f]{8}$/.test(c.displayName))
        const idle = typeof c?.state === 'string' && !/^(Available|Starting|Provisioning|Rebuilding|Queued|Created|Awaiting)$/.test(c.state)
        if (ours && idle && c?.repository === SANDBOX_REPO && /^[A-Za-z0-9-]{1,90}$/.test(c?.name || '') && Number.isFinite(t) && now - t > 15 * 60_000) {
          await gh(['codespace', 'delete', '--codespace', c.name, '--force'], { timeoutMs: 2 * 60_000 }); n++
        }
      }
      return n
    },

    async scan({ url, ref, nonce, onSession = () => {} }) {
      if (branchProblem) throw new Error(branchProblem)
      if (branch !== 'main') onLog(`Using the sandbox config from branch ${branch} of ${SANDBOX_REPO} (BOUNCER_CODESPACE_BRANCH)`)
      // The config is checked at the branch's current commit, and the branch must still be at that commit once
      // the Codespace exists (create builds from the branch head): a push in between means it was not checked.
      const checked = await headSha()
      await verifyConfig(checked)
      onLog('Creating a throwaway Codespace from git-bouncer\'s own sandbox config (about a minute)...')
      // Registered before create, by display name: an interrupt during the minute create takes still finds
      // and deletes this run's Codespace.
      const session = { engine: 'codespace', name: null, displayName: runDisplayName() }
      onSession(session)
      let created = await gh(createArgs({ branch, displayName: session.displayName }))
      if (created.code !== 0 && /machine/i.test(created.stderr)) created = await gh(createArgs({ branch, machine: null, displayName: session.displayName }))
      const name = created.stdout.trim().split('\n').find(l => /^[A-Za-z0-9-]{1,90}$/.test(l.trim()))?.trim() ?? await findByDisplayName(session.displayName)
      if (created.code !== 0 || !name) {
        const e = new Error(`could not create a Codespace: ${created.stderr.trim().split('\n').pop() || 'unknown error'}`)
        e.session = session
        throw e
      }
      session.name = name
      try {
        if (await headSha().catch(() => null) !== checked) {
          // Deleted even with --keep: nobody should look around in a VM built from a config that wasn't checked.
          throw Object.assign(new Error(`git-bouncer's sandbox config (${SANDBOX_REPO}, branch ${branch}) changed while the Codespace was being created, so it was not used. Run the check again.`), { discardSandbox: true })
        }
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
      if (!session?.name) return null
      const r = await ssh(session.name, `cat -- "$HOME/bouncer/work/repo/"${shQuote(relPath)}`, { timeoutMs: 2 * 60_000, maxStdout: maxBytes })
      return r.code === 0 && !r.truncated ? r.stdout : null
    },

    async destroy(session) {
      if (!session) return
      // Interrupted before create said the name: look it up by this run's display name.
      if (!session.name && session.displayName) session.name = await findByDisplayName(session.displayName)
      if (!session.name) return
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
