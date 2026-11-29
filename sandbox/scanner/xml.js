// A small XML reader for MSBuild files, .nuspec files and nuget.config. It reads files as data and
// never evaluates them.
//
// Why not regexes: XML has comments, CDATA sections, processing instructions, ">" inside quoted
// attribute values, and character references. The 1.1.0 .NET review showed that each of these could
// make a regex see one thing while MSBuild saw another. This reader applies the XML rules that .NET's
// XmlReader applies to those constructs, in one linear pass:
//  - comments and processing instructions are skipped, CDATA is text, and &lt; &#101; &#x65; are decoded;
//  - attribute values may contain ">" (only "<" and "&" are special in them);
//  - an undeclared entity, or anything malformed, is an error, so callers report the file as not checked
//    instead of guessing;
//  - two consumers, two sets of rules (1.1.0 review round 2, C1/L3). NuGet reads .nuspec, nuget.config
//    and packages.config from a stream with XmlReader: a byte-order mark (UTF-8/16/32), BOM-less UTF-16/32
//    detected from the leading "<", then the encoding="..." declaration; a DOCTYPE is an error.
//    MSBuild reads build files through a StreamReader (byte-order mark, otherwise UTF-8) into an
//    XmlTextReader, which ignores the declared encoding, ignores a DOCTYPE (DtdProcessing.Ignore) and
//    doesn't check character references (&#0; is allowed): decodeMsbuild() and parseXml(.., {msbuild: true}).
// Everything is index-based (indexOf, no backtracking), so a hostile 16 MiB file is still read in linear
// time. Elements, attributes and nesting depth are capped.

export class XmlError extends Error {}

export const XML_LIMITS = Object.freeze({ maxElements: 200_000, maxAttributes: 1_000, maxDepth: 2_000 })

// --- encodings -------------------------------------------------------------------------------------

const UTF8_NAMES = new Set(['utf-8', 'utf8', 'us-ascii', 'ascii'])
const WIDE_NAMES = /^(utf-?16|utf-?32|ucs-?2|ucs-?4|unicode|utf-?16[lb]e|utf-?32[lb]e|unicodefffe)$/

function utf32(b, le) {
  const n = b.length >> 2
  const out = Buffer.allocUnsafe(n * 4)
  let k = 0
  for (let i = 0; i < n; i++) {
    const cp = le ? b.readUInt32LE(i * 4) : b.readUInt32BE(i * 4)
    if (cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) { out.writeUInt16LE(0xfffd, k); k += 2 } else if (cp > 0xffff) {
      const c = cp - 0x10000
      out.writeUInt16LE(0xd800 + (c >> 10), k)
      out.writeUInt16LE(0xdc00 + (c & 0x3ff), k + 2)
      k += 4
    } else { out.writeUInt16LE(cp, k); k += 2 }
  }
  return new TextDecoder('utf-16le').decode(out.subarray(0, k))
}

/**
 * The encoding the first bytes announce: a byte-order mark, or a leading "<" in UTF-16/32 (which
 * XmlReader also recognizes). null when the bytes are ASCII-compatible.
 * @returns {{encoding: string, skip: number}|null}
 */
function sniff(b) {
  const n = b.length
  if (n >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) return { encoding: 'utf-8', skip: 3 }
  if (n >= 4 && b[0] === 0xff && b[1] === 0xfe && b[2] === 0 && b[3] === 0) return { encoding: 'utf-32le', skip: 4 }
  if (n >= 4 && b[0] === 0 && b[1] === 0 && b[2] === 0xfe && b[3] === 0xff) return { encoding: 'utf-32be', skip: 4 }
  if (n >= 2 && b[0] === 0xff && b[1] === 0xfe) return { encoding: 'utf-16le', skip: 2 }
  if (n >= 2 && b[0] === 0xfe && b[1] === 0xff) return { encoding: 'utf-16be', skip: 2 }
  if (n >= 4 && b[0] === 0x3c && b[1] === 0 && b[2] === 0 && b[3] === 0) return { encoding: 'utf-32le', skip: 0 }
  if (n >= 4 && b[0] === 0 && b[1] === 0 && b[2] === 0 && b[3] === 0x3c) return { encoding: 'utf-32be', skip: 0 }
  if (n >= 2 && b[0] === 0x3c && b[1] === 0) return { encoding: 'utf-16le', skip: 0 }
  if (n >= 2 && b[0] === 0 && b[1] === 0x3c) return { encoding: 'utf-16be', skip: 0 }
  return null
}

/** The encoding a byte-order mark (or a UTF-16/32 "<") announces, or null. */
export const sniffEncoding = b => sniff(b)?.encoding ?? null

/**
 * Decode bytes the way .NET's XmlReader does. Never throws.
 * @param {Buffer} b
 * @returns {{text: string, encoding: string, error: string|null}}
 */
export function decodeXml(b) {
  const n = b.length
  const ok = (text, encoding) => ({ text, encoding, error: null })
  const s = sniff(b)
  if (s) {
    const body = b.subarray(s.skip)
    if (s.encoding === 'utf-8') return ok(body.toString('utf8'), 'utf-8')
    if (s.encoding.startsWith('utf-32')) return ok(utf32(body, s.encoding === 'utf-32le'), s.encoding)
    return ok(new TextDecoder(s.encoding).decode(body), s.encoding)
  }
  // ASCII-compatible bytes: the XML declaration, if any, names the encoding.
  const head = b.toString('latin1', 0, Math.min(n, 512))
  const decl = head.match(/^<\?xml[ \t\r\n][^?>]{0,400}?encoding[ \t\r\n]*=[ \t\r\n]*(["'])([A-Za-z][A-Za-z0-9._:-]{0,40})\1/)
  const utf8 = b.toString('utf8')
  if (!decl) return ok(utf8, 'utf-8')
  const name = decl[2].toLowerCase()
  if (UTF8_NAMES.has(name)) return ok(utf8, 'utf-8')
  if (WIDE_NAMES.test(name)) return { text: utf8, encoding: name, error: `it declares the ${name} encoding but is not written in it` }
  let d
  try { d = new TextDecoder(name) } catch { return { text: utf8, encoding: name, error: `it uses the ${name} encoding, which git-bouncer can't read` } }
  if (d.encoding === 'replacement' || d.encoding === 'x-user-defined') return { text: utf8, encoding: name, error: `it uses the ${name} encoding, which git-bouncer can't read` }
  if (d.encoding === 'utf-8') return ok(utf8, 'utf-8')
  if (/^utf-16/.test(d.encoding)) return { text: utf8, encoding: name, error: `it declares the ${name} encoding but is not written in it` }
  return ok(d.decode(b), d.encoding)
}

/**
 * Decode an MSBuild file the way MSBuild does (XmlReaderExtension: StreamReader(UTF-8,
 * detectEncodingFromByteOrderMarks) + XmlTextReader over the text): a byte-order mark if there is one,
 * otherwise UTF-8 with invalid bytes replaced. The encoding="..." declaration is ignored, so a file that
 * declares shift_jis can't make git-bouncer read a different document than MSBuild does (review round 2, C1).
 * @returns {{text: string, encoding: string, error: null}}
 */
export function decodeMsbuild(b) {
  const n = b.length
  const ok = (text, encoding) => ({ text, encoding, error: null })
  if (n >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) return ok(b.subarray(3).toString('utf8'), 'utf-8')
  if (n >= 4 && b[0] === 0xff && b[1] === 0xfe && b[2] === 0 && b[3] === 0) return ok(utf32(b.subarray(4), true), 'utf-32le')
  if (n >= 4 && b[0] === 0 && b[1] === 0 && b[2] === 0xfe && b[3] === 0xff) return ok(utf32(b.subarray(4), false), 'utf-32be')
  if (n >= 2 && b[0] === 0xff && b[1] === 0xfe) return ok(new TextDecoder('utf-16le').decode(b.subarray(2)), 'utf-16le')
  if (n >= 2 && b[0] === 0xfe && b[1] === 0xff) return ok(new TextDecoder('utf-16be').decode(b.subarray(2)), 'utf-16be')
  return ok(new TextDecoder('utf-8').decode(b), 'utf-8')
}

// --- parsing ---------------------------------------------------------------------------------------

const isWs = c => c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d
const isNameStart = c => (c >= 0x61 && c <= 0x7a) || (c >= 0x41 && c <= 0x5a) || c === 0x5f || c === 0x3a || (c >= 0xc0 && c !== 0xd7 && c !== 0xf7)
const isNameChar = c => isNameStart(c) || (c >= 0x30 && c <= 0x39) || c === 0x2d || c === 0x2e || c === 0xb7

const NAMED = { lt: '<', gt: '>', amp: '&', quot: '"', apos: '\'' }

function charRef(ref, lax) {
  let cp
  if (/^#x[0-9a-fA-F]{1,6}$/.test(ref)) cp = Number.parseInt(ref.slice(2), 16)
  else if (/^#[0-9]{1,7}$/.test(ref)) cp = Number.parseInt(ref.slice(1), 10)
  else return null
  const legal = cp === 0x9 || cp === 0xa || cp === 0xd || (cp >= 0x20 && cp <= 0xd7ff) || (cp >= 0xe000 && cp <= 0xfffd) || (cp >= 0x10000 && cp <= 0x10ffff)
  if (legal) return String.fromCodePoint(cp)
  // XmlTextReader (Normalization off, as MSBuild uses it) accepts any character reference: &#0; included.
  if (lax && cp <= 0x10ffff) return cp >= 0xd800 && cp <= 0xdfff ? '\ufffd' : String.fromCodePoint(cp)
  return null
}

/** Decode entity and character references. Linear: each "&" looks at most 12 characters ahead. */
export function decodeEntities(s, lax = false) {
  let amp = s.indexOf('&')
  if (amp === -1) return s
  let out = ''
  let i = 0
  while (amp !== -1) {
    out += s.slice(i, amp)
    let semi = -1
    for (let k = amp + 1; k < s.length && k <= amp + 12; k++) if (s.charCodeAt(k) === 0x3b) { semi = k; break }
    if (semi === -1) throw new XmlError('a "&" that is not a valid reference')
    const ref = s.slice(amp + 1, semi)
    const v = Object.hasOwn(NAMED, ref) ? NAMED[ref] : charRef(ref, lax)
    if (v === null) throw new XmlError(`it uses an undeclared entity &${ref.slice(0, 12)};`)
    out += v
    i = semi + 1
    amp = s.indexOf('&', i)
  }
  return out + s.slice(i)
}

/**
 * @typedef {{name: string, local: string, attrs: Map<string, string[]>, children: XmlElement[], text: string, parent: XmlElement|null}} XmlElement
 *   local: the name after any prefix, lowercased. attrs: lowercased attribute name -> every value it has
 *   (two attributes that differ only in case are both kept). text: the element's own text and CDATA.
 */

/**
 * Parse an XML document. Never throws for bad input.
 * @param {string} input
 * @param {{msbuild?: boolean, maxElements?: number, maxAttributes?: number, maxDepth?: number}} [limits]
 *   msbuild: MSBuild's XmlTextReader rules: a DOCTYPE before the root is skipped (DtdProcessing.Ignore;
 *   entities it declares are still undeclared), and character references are not range-checked.
 * @returns {{root: XmlElement|null, error: string|null}} On an error, `root` is whatever was read so far.
 */
export function parseXml(input, limits = {}) {
  const { maxElements, maxAttributes, maxDepth, msbuild = false } = { ...XML_LIMITS, ...limits }
  let text = String(input)
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1)
  if (text.includes('\r')) text = text.replace(/\r\n?/g, '\n') // XML end-of-line handling
  const doc = { name: '#document', local: '#document', attrs: new Map(), children: [], text: '', parent: null }
  const n = text.length
  let cur = doc
  let count = 0
  let depth = 0
  const fail = msg => { throw new XmlError(msg) }
  const skipWs = j => { while (j < n && isWs(text.charCodeAt(j))) j++; return j }
  const readName = j => {
    if (j >= n || !isNameStart(text.charCodeAt(j))) return j
    j++
    while (j < n && isNameChar(text.charCodeAt(j))) j++
    return j
  }
  const addText = s => {
    if (cur === doc) { if (/[^ \t\n]/.test(s)) fail('there is text outside the root element') } else cur.text += decodeEntities(s, msbuild)
  }
  /** The end of a DOCTYPE: its internal subset ([...]) may hold quoted strings, comments and ">" (linear). */
  const doctypeEnd = start => {
    let q = null
    let depth = 0
    for (let j = start; j < n; j++) {
      const c = text[j]
      if (q) { if (c === q) q = null; continue }
      if (c === '"' || c === '\'') q = c
      else if (c === '<' && text.startsWith('<!--', j)) { const e = text.indexOf('-->', j + 4); if (e === -1) return -1; j = e + 2 } else if (c === '[') depth++
      else if (c === ']') depth--
      else if (c === '>' && depth <= 0) return j
    }
    return -1
  }
  try {
    let i = 0
    while (i < n) {
      const lt = text.indexOf('<', i)
      if (lt === -1) { addText(text.slice(i)); break }
      if (lt > i) addText(text.slice(i, lt))
      if (text.startsWith('<!--', lt)) {
        const e = text.indexOf('-->', lt + 4)
        if (e === -1) fail('a comment is never closed')
        i = e + 3
        continue
      }
      if (text.startsWith('<![CDATA[', lt)) {
        if (cur === doc) fail('there is a CDATA section outside the root element')
        const e = text.indexOf(']]>', lt + 9)
        if (e === -1) fail('a CDATA section is never closed')
        cur.text += text.slice(lt + 9, e)
        i = e + 3
        continue
      }
      if (text.startsWith('<?', lt)) {
        const e = text.indexOf('?>', lt + 2)
        if (e === -1) fail('a processing instruction is never closed')
        i = e + 2
        continue
      }
      if (msbuild && text.startsWith('<!DOCTYPE', lt) && cur === doc && !doc.children.length) {
        const e = doctypeEnd(lt + 9)
        if (e === -1) fail('a DOCTYPE is never closed')
        i = e + 1
        continue
      }
      if (text.startsWith('<!', lt)) fail(text.startsWith('<!DOCTYPE', lt) ? 'it has a DOCTYPE, which can define entities' : 'it has a "<!" that is not a comment or CDATA')
      if (text.charCodeAt(lt + 1) === 0x2f) { // </name>
        const ne = readName(lt + 2)
        if (ne === lt + 2) fail('it has a malformed end tag')
        const name = text.slice(lt + 2, ne)
        const j = skipWs(ne)
        if (text.charCodeAt(j) !== 0x3e) fail('it has a malformed end tag')
        if (cur === doc || cur.name !== name) fail(`</${name.slice(0, 60)}> does not close the open element`)
        cur = cur.parent
        depth--
        i = j + 1
        continue
      }
      const ne = readName(lt + 1)
      if (ne === lt + 1) fail('it has a "<" that does not start a tag')
      if (cur === doc && doc.children.length) fail('it has more than one root element')
      if (++count > maxElements) fail(`it has more than ${maxElements} elements`)
      const name = text.slice(lt + 1, ne)
      const colon = name.lastIndexOf(':')
      const el = { name, local: (colon === -1 ? name : name.slice(colon + 1)).toLowerCase(), attrs: new Map(), children: [], text: '', parent: cur }
      const seen = new Set()
      let j = ne
      let empty = false
      for (;;) {
        const k = skipWs(j)
        if (k >= n) fail(`<${name.slice(0, 60)}> is never closed`)
        const c = text.charCodeAt(k)
        if (c === 0x3e) { j = k + 1; break }
        if (c === 0x2f && text.charCodeAt(k + 1) === 0x3e) { j = k + 2; empty = true; break }
        if (k === j) fail('attributes must be separated by whitespace')
        const an = readName(k)
        if (an === k) fail('it has a malformed attribute')
        const aname = text.slice(k, an)
        let q = skipWs(an)
        if (text.charCodeAt(q) !== 0x3d) fail('an attribute has no value')
        q = skipWs(q + 1)
        const quote = text[q]
        if (quote !== '"' && quote !== '\'') fail('an attribute value is not quoted')
        const close = text.indexOf(quote, q + 1)
        if (close === -1) fail('an attribute value is never closed')
        const raw = text.slice(q + 1, close)
        if (raw.includes('<')) fail('an attribute value contains "<"')
        if (seen.has(aname)) fail(`the attribute ${aname.slice(0, 60)} appears twice`)
        seen.add(aname)
        if (seen.size > maxAttributes) fail(`an element has more than ${maxAttributes} attributes`)
        const key = aname.toLowerCase()
        if (!el.attrs.has(key)) el.attrs.set(key, [])
        el.attrs.get(key).push(decodeEntities(raw.replace(/[\t\n]/g, ' '), msbuild))
        j = close + 1
      }
      cur.children.push(el)
      if (!empty) {
        cur = el
        if (++depth > maxDepth) fail(`elements are nested more than ${maxDepth} deep`)
      }
      i = j
    }
    if (cur !== doc) fail(`<${cur.name.slice(0, 60)}> is never closed`)
    if (!doc.children.length) fail('it has no root element')
  } catch (e) {
    if (!(e instanceof XmlError)) throw e
    return { root: doc.children[0] ?? null, error: e.message }
  }
  return { root: doc.children[0], error: null }
}

// --- reading the tree ------------------------------------------------------------------------------

/** Every element under `el` (itself included), in document order. Iterative: depth can't overflow the stack. */
export function* descendants(el) {
  if (!el) return
  const stack = [el]
  while (stack.length) {
    const e = stack.pop()
    yield e
    for (let i = e.children.length - 1; i >= 0; i--) stack.push(e.children[i])
  }
}

/** The first value of an attribute (case-insensitive name), or undefined. */
export const attr = (el, name) => el.attrs.get(name)?.[0]

/** Every value of an attribute, however it was capitalized. */
export const attrAll = (el, name) => el.attrs.get(name) ?? []

/** All text inside an element, its descendants' included, in document order. */
export function innerText(el) {
  let out = ''
  for (const e of descendants(el)) out += e.text
  return out
}

/** Every attribute value and every piece of text in the tree, for whole-file heuristics. */
export function flatText(el) {
  let out = ''
  for (const e of descendants(el)) {
    for (const vs of e.attrs.values()) for (const v of vs) out += ` ${v}`
    if (e.text) out += ` ${e.text}`
  }
  return out
}
