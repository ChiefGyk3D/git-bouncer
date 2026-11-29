// Build zip archives (and NuGet packages) at test time, so no archive is ever committed.
//
// `makeZip` writes a plain, valid archive. Each entry can override what the headers claim
// (`claim: {size, csize, crc, method, flags, localOffset}`), which is how the abuse tests build
// archives that lie about themselves.

import { deflateRawSync } from 'node:zlib'
import { crc32 } from '../../sandbox/scanner/zip.js'

/**
 * @param {{name: string, data: string|Buffer, method?: 0|8, claim?: object}[]} files
 * @param {{comment?: Buffer, extraCentral?: Buffer}} [opts]
 */
export function makeZip(files, { comment = Buffer.alloc(0) } = {}) {
  const locals = []
  const centrals = []
  let offset = 0
  for (const f of files) {
    const data = Buffer.isBuffer(f.data) ? f.data : Buffer.from(f.data)
    const method = f.method ?? 8
    const body = method === 8 ? deflateRawSync(data) : data
    const name = Buffer.from(f.name, 'utf8')
    const c = { size: data.length, csize: body.length, crc: crc32(data), method, flags: 0x800, localOffset: offset, ...(f.claim || {}) }
    const local = Buffer.alloc(30)
    local.writeUInt32LE(0x04034b50, 0)
    local.writeUInt16LE(20, 4)
    local.writeUInt16LE(c.flags, 6)
    local.writeUInt16LE(c.method, 8)
    local.writeUInt32LE(c.crc, 14)
    local.writeUInt32LE(c.csize, 18)
    local.writeUInt32LE(c.size, 22)
    local.writeUInt16LE(name.length, 26)
    locals.push(local, name, body)
    const central = Buffer.alloc(46)
    central.writeUInt32LE(0x02014b50, 0)
    central.writeUInt16LE(20, 4)
    central.writeUInt16LE(20, 6)
    central.writeUInt16LE(c.flags, 8)
    central.writeUInt16LE(c.method, 10)
    central.writeUInt32LE(c.crc, 16)
    central.writeUInt32LE(c.csize, 20)
    central.writeUInt32LE(c.size, 24)
    central.writeUInt16LE(name.length, 28)
    central.writeUInt32LE(c.localOffset, 42)
    centrals.push(central, name)
    offset += 30 + name.length + body.length
  }
  const cd = Buffer.concat(centrals)
  const eocd = Buffer.alloc(22)
  eocd.writeUInt32LE(0x06054b50, 0)
  eocd.writeUInt16LE(files.length, 8)
  eocd.writeUInt16LE(files.length, 10)
  eocd.writeUInt32LE(cd.length, 12)
  eocd.writeUInt32LE(offset, 16)
  eocd.writeUInt16LE(comment.length, 20)
  return Buffer.concat([...locals, cd, eocd, comment])
}

/**
 * A NuGet package: a .nuspec (with dependencies) plus any files.
 * @param {{id: string, version: string, deps?: [string, string][], files?: Record<string, string|Buffer>}} p
 */
export function makeNupkg({ id, version, deps = [], files = {} }) {
  const dependencies = deps.length
    ? `<dependencies><group targetFramework="net8.0">${deps.map(([d, v]) => `<dependency id="${d}" version="${v}" />`).join('')}</group></dependencies>`
    : ''
  const nuspec = `<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata><id>${id}</id><version>${version}</version><authors>test</authors><description>test</description>${dependencies}</metadata>
</package>`
  return makeZip([{ name: `${id}.nuspec`, data: nuspec }, ...Object.entries(files).map(([name, data]) => ({ name, data }))])
}
