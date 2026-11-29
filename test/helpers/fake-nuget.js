// A stand-in for nuget.org in unit tests: a `fetch` function that answers nuget.org's real URLs from
// memory. Nothing listens on a port and nothing touches the network. The scanner still checks every
// URL against nuget.org, so this fake can't be used to point it anywhere else.

const FLAT = 'https://api.nuget.org/v3-flatcontainer/'
const SEARCH = 'https://azuresearch-usnc.nuget.org/query'

/**
 * @param {{packages?: Record<string, Buffer>, verified?: string[], downloads?: Record<string, number>, index?: object, onRequest?: (url: string) => Response|undefined}} opts
 *   packages: 'Id@1.2.3' -> .nupkg bytes (the version as nuget.org normalizes it)
 */
export function fakeNuget({ packages = {}, verified = [], downloads = {}, index, onRequest } = {}) {
  const byId = new Map()
  for (const [key, buf] of Object.entries(packages)) {
    const at = key.lastIndexOf('@')
    const id = key.slice(0, at).toLowerCase()
    if (!byId.has(id)) byId.set(id, new Map())
    byId.get(id).set(key.slice(at + 1).toLowerCase(), buf)
  }
  const ok = verified.map(v => v.toLowerCase())
  const calls = []
  const json = obj => new Response(JSON.stringify(obj), { status: 200, headers: { 'content-type': 'application/json' } })
  const notFound = () => new Response('not found', { status: 404 })
  async function fetch(url) {
    calls.push(url)
    const custom = onRequest?.(url)
    if (custom) return custom
    if (url === 'https://api.nuget.org/v3/index.json') {
      return json(index ?? { version: '3.0.0', resources: [{ '@id': FLAT, '@type': 'PackageBaseAddress/3.0.0' }, { '@id': SEARCH, '@type': 'SearchQueryService/3.5.0' }] })
    }
    if (url.startsWith(SEARCH)) {
      const q = decodeURIComponent(new URL(url).searchParams.get('q') || '').replace(/^packageid:/, '')
      return json({ totalHits: 1, data: [{ id: q, verified: ok.includes(q.toLowerCase()), totalDownloads: downloads[q] ?? downloads[q.toLowerCase()] ?? 0 }] })
    }
    if (url.startsWith(FLAT)) {
      const parts = url.slice(FLAT.length).split('/').map(decodeURIComponent)
      const versions = byId.get(parts[0])
      if (!versions) return notFound()
      if (parts[1] === 'index.json') return json({ versions: [...versions.keys()] })
      const buf = versions.get(parts[1])
      return buf && parts[2] === `${parts[0]}.${parts[1]}.nupkg` ? new Response(buf, { status: 200 }) : notFound()
    }
    return notFound()
  }
  return { fetch, calls }
}
