// The zip reader reads NuGet packages from the internet, so these tests are mostly archives that lie.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { deflateRawSync } from 'node:zlib'
import { listZip, readEntry, openZip, crc32, ZipError } from '../sandbox/scanner/zip.js'
import { makeZip } from './helpers/zip.js'

const zipErr = re => err => err instanceof ZipError && re.test(err.message)

test('a normal archive lists and reads stored and deflated entries', () => {
  const buf = makeZip([{ name: 'a.txt', data: 'hello', method: 0 }, { name: 'build/x.targets', data: '<Project />'.repeat(50) }])
  const z = openZip(buf)
  assert.deepEqual(z.entries.map(e => e.name), ['a.txt', 'build/x.targets'])
  assert.equal(z.read(z.entries[0]).toString(), 'hello')
  assert.equal(z.read(z.entries[1]).toString(), '<Project />'.repeat(50))
})

test('crc32 matches the standard check value', () => {
  assert.equal(crc32(Buffer.from('123456789')), 0xcbf43926)
})

test('entry names are returned as data, never turned into paths', () => {
  const buf = makeZip([{ name: '../../../etc/passwd', data: 'x' }, { name: 'C:\\Windows\\x.dll', data: 'y' }])
  assert.deepEqual(listZip(buf).map(e => e.name), ['../../../etc/passwd', 'C:\\Windows\\x.dll'])
})

test('garbage, truncated and empty inputs are errors, not crashes', () => {
  assert.throws(() => listZip(Buffer.from('not a zip at all, just text padding padding')), zipErr(/end-of-central-directory/))
  assert.throws(() => listZip(Buffer.alloc(5)), zipErr(/too short/))
  const good = makeZip([{ name: 'a', data: 'abc' }])
  assert.throws(() => listZip(good.subarray(0, good.length - 3)), ZipError)
  assert.throws(() => listZip(good.subarray(10)), ZipError)
})

test('encrypted entries are refused', () => {
  const buf = makeZip([{ name: 'a', data: 'abc', claim: { flags: 0x801 } }])
  assert.throws(() => listZip(buf), zipErr(/encrypted/))
})

test('ZIP64 markers are refused', () => {
  const buf = makeZip([{ name: 'a', data: 'abc', claim: { size: 0xffffffff } }])
  assert.throws(() => listZip(buf), zipErr(/ZIP64/))
})

test('too many entries is an error before anything is read', () => {
  const buf = makeZip(Array.from({ length: 30 }, (_, i) => ({ name: `f${i}`, data: 'x', method: 0 })))
  assert.throws(() => listZip(buf, { maxEntries: 20 }), zipErr(/30 entries/))
})

test('an entry that declares a huge size is refused before it is inflated', () => {
  const buf = makeZip([{ name: 'big', data: 'x'.repeat(1000) }])
  const [e] = listZip(buf)
  assert.throws(() => readEntry(buf, e, { maxEntryBytes: 100 }), zipErr(/1000 bytes/))
})

test('a deflate stream that inflates past its declared size is stopped (zip bomb)', () => {
  // 8 MiB of zeros compresses to a few KiB; the header claims 16 bytes.
  const bomb = Buffer.alloc(8 * 1024 * 1024)
  const body = deflateRawSync(bomb)
  const buf = makeZip([{ name: 'bomb', data: bomb, claim: { size: 16, csize: body.length } }])
  const [e] = listZip(buf)
  assert.throws(() => readEntry(buf, e), zipErr(/decompressed|size/))
})

test('overlapping entries (two records sharing the same bytes) are refused', () => {
  const buf = makeZip([{ name: 'a', data: 'payload' }, { name: 'b', data: 'other', claim: { localOffset: 0 } }])
  assert.throws(() => listZip(buf), zipErr(/overlap|local header/))
})

test('a local header offset outside the archive is refused', () => {
  const buf = makeZip([{ name: 'a', data: 'abc', claim: { localOffset: 999999 } }])
  assert.throws(() => listZip(buf), zipErr(/out of bounds/))
})

test('a wrong CRC is refused', () => {
  const buf = makeZip([{ name: 'a', data: 'abc', claim: { crc: 1234 } }])
  const [e] = listZip(buf)
  assert.throws(() => readEntry(buf, e), zipErr(/CRC/))
})

test('unsupported compression methods are refused when read', () => {
  const buf = makeZip([{ name: 'a', data: 'abc', method: 0, claim: { method: 12 } }])
  const [e] = listZip(buf)
  assert.throws(() => readEntry(buf, e), zipErr(/method 12/))
})

test('a stored entry whose sizes disagree is refused', () => {
  const buf = makeZip([{ name: 'a', data: 'abcdef', method: 0, claim: { size: 3 } }])
  const [e] = listZip(buf)
  assert.throws(() => readEntry(buf, e), zipErr(/sizes disagree/))
})

test('the total read budget is enforced across entries', () => {
  const buf = makeZip([{ name: 'a', data: 'x'.repeat(600) }, { name: 'b', data: 'y'.repeat(600) }])
  const z = openZip(buf, { maxTotalBytes: 1000 })
  z.read(z.entries[0])
  assert.throws(() => z.read(z.entries[1]), zipErr(/in total/))
})

test('a comment length that does not reach the end of the file is refused, not worked around', () => {
  // A second, fake end-of-directory record inside the comment: .NET would use the last one, so a
  // mismatch must be an error rather than a silent switch to a different directory.
  const fake = Buffer.alloc(22)
  fake.writeUInt32LE(0x06054b50, 0)
  fake.writeUInt16LE(5, 20) // claims a 5-byte comment, but nothing follows
  const buf = makeZip([{ name: 'a', data: 'abc' }], { comment: fake })
  assert.throws(() => listZip(buf), zipErr(/comment length/))
})

test('NuGet\'s content hash is the hash of the package without its repository signature', async () => {
  const { nugetContentHash } = await import('../sandbox/scanner/zip.js')
  const { createHash } = await import('node:crypto')
  const files = [{ name: 'Pkg.nuspec', data: '<package />' }, { name: 'lib/net8.0/Pkg.dll', data: Buffer.alloc(300, 7) }]
  const unsigned = makeZip(files)
  const signed = makeZip([...files, { name: '.signature.p7s', data: Buffer.alloc(900, 1), method: 0 }])
  const sha = b => createHash('sha512').update(b).digest('base64')
  assert.equal(nugetContentHash(signed), sha(unsigned), 'signed: the hash of the archive as it was before signing')
  assert.equal(nugetContentHash(unsigned), sha(unsigned), 'unsigned: the hash of the file itself')
  assert.notEqual(sha(signed), sha(unsigned))
})
