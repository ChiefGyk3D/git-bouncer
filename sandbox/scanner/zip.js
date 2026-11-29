// A small, read-only zip reader for NuGet packages (.nupkg files are zip archives).
//
// Packages come from the internet, so every archive is treated as hostile:
//  - everything happens in memory; nothing is ever extracted to disk, and entry names are only data
//    (a name like "../../x" or "C:\x" is reported as text, never turned into a path);
//  - only "stored" and "deflate" entries are read, and encrypted, multi-disk and ZIP64 archives are
//    refused outright;
//  - every offset is bounds-checked, entries may not overlap each other or the central directory
//    (overlapping entries are how "zip bombs" multiply their size), and each entry's inflated size is
//    capped and must match what the archive declared, CRC included;
//  - the end-of-central-directory record is the LAST one in the file, the way .NET's ZipArchive (and
//    so NuGet) finds it. Parsing a different directory than NuGet would let a package show the scanner
//    one set of files and NuGet another, so anything inconsistent is an error, never a fallback.
//
// Errors are ZipError. Callers report them as "could not be inspected" (a coverage gap).

import { createHash } from 'node:crypto'
import { inflateRawSync, constants as zlibConstants } from 'node:zlib'

export class ZipError extends Error {}

export const ZIP_LIMITS = Object.freeze({
  maxEntries: 20000,
  maxEntryBytes: 64 * 1024 * 1024,
  maxTotalBytes: 256 * 1024 * 1024,
})

const SIG_EOCD = 0x06054b50
const SIG_ZIP64_LOCATOR = 0x07064b50
const SIG_CENTRAL = 0x02014b50
const SIG_LOCAL = 0x04034b50
const EOCD_SIZE = 22
const CENTRAL_SIZE = 46
const LOCAL_SIZE = 30

const CRC_TABLE = (() => {
  const t = new Uint32Array(256)
  for (let n = 0; n < 256; n++) {
    let c = n
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1
    t[n] = c >>> 0
  }
  return t
})()

/** CRC-32 (the zip polynomial). zlib.crc32 only exists from Node 22.2, and we support all of 22. */
export function crc32(buf) {
  let c = 0xffffffff
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8)
  return (c ^ 0xffffffff) >>> 0
}

const fail = msg => { throw new ZipError(msg) }

/**
 * List the entries of a zip archive held in `buf`.
 * @param {Buffer} buf
 * @param {{maxEntries?: number}} [limits]
 * @returns {{name: string, method: number, size: number, csize: number, crc: number, flags: number,
 *            localOffset: number, dataStart: number}[]}
 */
export function listZip(buf, limits) {
  return parseZip(buf, limits).entries
}

function parseZip(buf, { maxEntries = ZIP_LIMITS.maxEntries } = {}) {
  if (!Buffer.isBuffer(buf) || buf.length < EOCD_SIZE) fail('not a zip archive (too short)')
  // The last end-of-central-directory signature within the maximum comment length.
  let eocd = -1
  const stop = Math.max(0, buf.length - EOCD_SIZE - 0xffff)
  for (let i = buf.length - EOCD_SIZE; i >= stop; i--) {
    if (buf.readUInt32LE(i) === SIG_EOCD) { eocd = i; break }
  }
  if (eocd === -1) fail('not a zip archive (no end-of-central-directory record)')
  const disk = buf.readUInt16LE(eocd + 4)
  const cdDisk = buf.readUInt16LE(eocd + 6)
  const onDisk = buf.readUInt16LE(eocd + 8)
  const total = buf.readUInt16LE(eocd + 10)
  const cdSize = buf.readUInt32LE(eocd + 12)
  const cdOffset = buf.readUInt32LE(eocd + 16)
  const commentLen = buf.readUInt16LE(eocd + 20)
  if (eocd + EOCD_SIZE + commentLen !== buf.length) fail('the archive comment length does not match the file')
  if (disk !== 0 || cdDisk !== 0 || onDisk !== total) fail('multi-disk archives are not supported')
  if (total === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) fail('ZIP64 archives are not supported')
  if (eocd >= 20 && buf.readUInt32LE(eocd - 20) === SIG_ZIP64_LOCATOR) fail('ZIP64 archives are not supported')
  if (total > maxEntries) fail(`the archive has ${total} entries (more than the ${maxEntries} the scanner reads)`)
  if (cdOffset + cdSize !== eocd) fail('the central directory is not where the archive says it is')

  const entries = []
  let p = cdOffset
  for (let n = 0; n < total; n++) {
    if (p + CENTRAL_SIZE > eocd || buf.readUInt32LE(p) !== SIG_CENTRAL) fail('a central directory record is malformed')
    const flags = buf.readUInt16LE(p + 8)
    const method = buf.readUInt16LE(p + 10)
    const crc = buf.readUInt32LE(p + 16)
    const csize = buf.readUInt32LE(p + 20)
    const size = buf.readUInt32LE(p + 24)
    const nameLen = buf.readUInt16LE(p + 28)
    const extraLen = buf.readUInt16LE(p + 30)
    const commentLength = buf.readUInt16LE(p + 32)
    const startDisk = buf.readUInt16LE(p + 34)
    const localOffset = buf.readUInt32LE(p + 42)
    const end = p + CENTRAL_SIZE + nameLen + extraLen + commentLength
    if (end > eocd) fail('a central directory record runs past the directory')
    if (flags & 0x1) fail('encrypted archives are not supported')
    if (startDisk !== 0) fail('multi-disk archives are not supported')
    if (csize === 0xffffffff || size === 0xffffffff || localOffset === 0xffffffff) fail('ZIP64 archives are not supported')
    // bit 11: UTF-8 names. Without it, .NET (Core) still decodes names as UTF-8 and .NET Framework as the
    // OEM code page (CP437): `names` has every reading, so a lookup matches whichever one NuGet makes
    // (review round 2, H7). `name` is the first.
    const raw = buf.subarray(p + CENTRAL_SIZE, p + CENTRAL_SIZE + nameLen)
    const names = flags & 0x800 ? [raw.toString('utf8')] : [...new Set([raw.toString('utf8'), cp437(raw), raw.toString('latin1')])]
    const name = names[0]

    if (localOffset + LOCAL_SIZE > cdOffset || buf.readUInt32LE(localOffset) !== SIG_LOCAL) fail(`the local header of an entry is missing or out of bounds`)
    const dataStart = localOffset + LOCAL_SIZE + buf.readUInt16LE(localOffset + 26) + buf.readUInt16LE(localOffset + 28)
    if (dataStart + csize > cdOffset) fail('an entry\'s data runs into the central directory')
    entries.push({ name, names, method, size, csize, crc, flags, localOffset, dataStart, centralPos: p, centralLen: end - p })
    p = end
  }
  if (p !== eocd) fail('the central directory has data the archive does not account for')

  // No two entries may share bytes. Sorted by position, each one must end before the next begins.
  const sorted = [...entries].sort((a, b) => a.localOffset - b.localOffset)
  for (let i = 1; i < sorted.length; i++) {
    const prev = sorted[i - 1]
    if (prev.dataStart + prev.csize > sorted[i].localOffset) fail('two entries overlap (a zip-bomb technique)')
  }
  return { entries, eocd }
}

/**
 * NuGet's content hash: what packages.lock.json records as `contentHash`. It is NOT the SHA-512 of the
 * downloaded file. nuget.org adds a repository signature (.signature.p7s) to every package, and the
 * hash is taken over the package as it was before that: the signature's entry removed, the offsets
 * after it shifted back, and the end record's counts and sizes adjusted. This follows NuGet's own
 * SignedPackageArchiveUtility.GetPackageContentHash, and was checked against real lockfiles.
 * @param {Buffer} buf
 * @returns {string} base64 SHA-512
 */
export function nugetContentHash(buf) {
  const { entries, eocd } = parseZip(buf)
  const sig = entries.find(e => e.name === '.signature.p7s')
  if (!sig || entries.length < 2) return createHash('sha512').update(buf).digest('base64')
  // A local record's full length: header, name, extra field, data, and the data descriptor if any.
  const recordLen = e => {
    let end = e.dataStart + e.csize
    if (e.flags & 0x8) end += end + 4 <= buf.length && buf.readUInt32LE(end) === 0x08074b50 ? 16 : 12
    return end - e.localOffset
  }
  const sigLen = recordLen(sig)
  const rest = entries.filter(e => e !== sig)
  const byCentral = [...entries].sort((a, b) => a.centralPos - b.centralPos)
  const h = createHash('sha512')
  h.update(buf.subarray(0, Math.min(...entries.map(e => e.localOffset))))
  for (const e of [...rest].sort((a, b) => a.localOffset - b.localOffset)) h.update(buf.subarray(e.localOffset, e.localOffset + recordLen(e)))
  for (const e of [...rest].sort((a, b) => a.centralPos - b.centralPos)) {
    h.update(buf.subarray(e.centralPos, e.centralPos + 42))
    const off = Buffer.alloc(4)
    off.writeUInt32LE((e.localOffset > sig.localOffset ? e.localOffset - sigLen : e.localOffset) >>> 0)
    h.update(off)
    h.update(buf.subarray(e.centralPos + CENTRAL_SIZE, e.centralPos + e.centralLen))
  }
  h.update(buf.subarray(eocd, eocd + 8))
  const tail = Buffer.alloc(12)
  tail.writeUInt16LE(entries.length - 1, 0)
  tail.writeUInt16LE(entries.length - 1, 2)
  tail.writeUInt32LE((eocd - byCentral[0].centralPos - sig.centralLen) >>> 0, 4)
  tail.writeUInt32LE((byCentral[0].centralPos - sigLen) >>> 0, 8)
  h.update(tail)
  h.update(buf.subarray(eocd + 20))
  return h.digest('base64')
}

/**
 * The first `n` bytes of an entry, without reading the rest (an entry too large to read in full can still
 * be told apart from an MSBuild file by how it starts). Not verified: only for deciding what to read.
 */
export function peekEntry(buf, e, n = 4096) {
  const data = buf.subarray(e.dataStart, e.dataStart + e.csize)
  if (e.method === 0) return Buffer.from(data.subarray(0, n))
  if (e.method !== 8) return Buffer.alloc(0)
  try {
    // A slice of the deflate stream, flushed rather than finished. Deflate expands at most ~1032x, so 8 KiB
    // in is under 9 MiB out (and capped there).
    return inflateRawSync(data.subarray(0, Math.min(data.length, 8192)), { finishFlush: zlibConstants.Z_SYNC_FLUSH, maxOutputLength: 9 * 1024 * 1024 }).subarray(0, n)
  } catch { return Buffer.alloc(0) }
}

/**
 * Read one entry's bytes, verified against its declared size and CRC.
 * @param {Buffer} buf
 * @param {ReturnType<typeof listZip>[number]} e
 * @param {{maxEntryBytes?: number}} [limits]
 */
export function readEntry(buf, e, { maxEntryBytes = ZIP_LIMITS.maxEntryBytes } = {}) {
  if (e.size > maxEntryBytes) fail(`an entry is ${e.size} bytes uncompressed (more than the ${maxEntryBytes} the scanner reads)`)
  const data = buf.subarray(e.dataStart, e.dataStart + e.csize)
  let out
  if (e.method === 0) {
    if (e.csize !== e.size) fail('a stored entry\'s sizes disagree')
    out = data
  } else if (e.method === 8) {
    try {
      // maxOutputLength stops inflation at the declared size: a lie about the size can't make us
      // allocate more than we already agreed to read.
      out = inflateRawSync(data, { maxOutputLength: Math.max(1, e.size) })
    } catch (err) {
      fail(`an entry could not be decompressed (${String(err && err.code || err && err.message || err).slice(0, 60)})`)
    }
  } else {
    fail(`compression method ${e.method} is not supported`)
  }
  if (out.length !== e.size) fail('an entry\'s size does not match the archive')
  if (crc32(out) !== e.crc) fail('an entry\'s checksum (CRC) does not match')
  return out
}

// The upper half of code page 437 (the zip format's default for names without the UTF-8 flag).
const CP437_HIGH = 'ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u00a0'
const cp437 = b => { let out = ''; for (const c of b) out += c < 0x80 ? String.fromCharCode(c) : CP437_HIGH[c - 0x80]; return out }

/**
 * Open an archive and read entries under a total budget.
 * @param {Buffer} buf
 * @param {Partial<typeof ZIP_LIMITS>} [limits]
 */
export function openZip(buf, limits = {}) {
  const l = { ...ZIP_LIMITS, ...limits }
  const entries = listZip(buf, l)
  let total = 0
  return {
    entries,
    read(e) {
      if (total + e.size > l.maxTotalBytes) fail(`reading this archive would exceed ${l.maxTotalBytes} bytes in total`)
      const out = readEntry(buf, e, l)
      total += out.length
      return out
    },
    peek: (e, n) => peekEntry(buf, e, n),
  }
}
