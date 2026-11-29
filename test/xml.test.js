// The XML reader behind the .NET checks: the constructs that let a regex see one thing and MSBuild
// another (1.1.0 review findings C3, C6, M3), and its cost on hostile input.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { parseXml, decodeXml, sniffEncoding, attr, innerText, descendants } from '../sandbox/scanner/xml.js'
import { decode, textsOf } from '../sandbox/scanner/checks/content.js'

const utf32 = (s, le = true) => {
  const cps = [...s].map(c => c.codePointAt(0))
  const b = Buffer.alloc(4 + cps.length * 4)
  if (le) b.writeUInt32LE(0xfeff, 0); else b.writeUInt32BE(0xfeff, 0)
  cps.forEach((cp, i) => (le ? b.writeUInt32LE(cp, 4 + i * 4) : b.writeUInt32BE(cp, 4 + i * 4)))
  return b
}
const names = root => [...descendants(root)].map(e => e.name)

test('comments, CDATA and processing instructions are what XML says, so none of them can hide an element', () => {
  const r = parseXml('<?pi with <!-- inside ?><Project><A><![CDATA[text with <!-- and <B>]]></A><!-- <Hidden/> --><C/></Project>')
  assert.equal(r.error, null)
  assert.deepEqual(names(r.root), ['Project', 'A', 'C'])
  assert.equal(r.root.children[0].text, 'text with <!-- and <B>')
})

test('">" inside an attribute value, single quotes and long values do not end the tag', () => {
  const r = parseXml(`<P><X Condition="2 > 1" Include='A.B' Notes="${'x'.repeat(10000)}" Version="1.0" /></P>`)
  assert.equal(r.error, null)
  const x = r.root.children[0]
  assert.equal(attr(x, 'include'), 'A.B')
  assert.equal(attr(x, 'version'), '1.0')
  assert.equal(attr(x, 'condition'), '2 > 1')
})

test('entity and character references are decoded in text and attributes; undeclared ones are an error', () => {
  const r = parseXml('<P a="-&#101;nc &#x41;&amp;&lt;">osk&#46;exe &quot;q&apos;</P>')
  assert.equal(attr(r.root, 'a'), '-enc A&<')
  assert.equal(r.root.text, 'osk.exe "q\'')
  assert.match(parseXml('<P>&nbsp;</P>').error, /undeclared entity/)
  assert.match(parseXml('<P>a & b</P>').error, /not a valid reference/)
  assert.match(parseXml('<P>&#0;</P>').error, /undeclared entity|not a valid/)
})

test('a DOCTYPE, mismatched or unclosed tags, two roots and "<" in an attribute are errors, not guesses', () => {
  for (const bad of ['<!DOCTYPE p [<!ENTITY e "x">]><p>&e;</p>', '<a><b></a></b>', '<a>', '<a/><b/>', '<a x="<"/>', '<a x=1/>', '<a x="1"y="2"/>', 'text']) {
    assert.ok(parseXml(bad).error, bad)
  }
  // Partial trees still come back, for the caller's fallback checks.
  assert.equal(parseXml('<Project><Exec Command="x"/><Broken').root.name, 'Project')
})

test('attribute names that differ only in case are both kept', () => {
  const r = parseXml('<P Version="1.0.0" VERSION="6.6.6" />')
  assert.deepEqual(r.root.attrs.get('version'), ['1.0.0', '6.6.6'])
})

test('innerText collects descendant text in document order', () => {
  assert.equal(innerText(parseXml('<a>1<b>2<c>3</c></b>4</a>').root), '1423')
})

test('encodings: UTF-8/16/32 byte-order marks, BOM-less UTF-16/32, and the encoding declaration', () => {
  const x = '<Project><Exec Command="a" /></Project>'
  for (const [buf, enc] of [
    [Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(x)]), 'utf-8'],
    [Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(x, 'utf16le')]), 'utf-16le'],
    [utf32(x, true), 'utf-32le'],
    [utf32(x, false), 'utf-32be'],
    [Buffer.from(x, 'utf16le'), 'utf-16le'], // no BOM: a UTF-16 "<"
    [utf32(x).subarray(4), 'utf-32le'], // no BOM: a UTF-32 "<"
    [Buffer.from(`<?xml version="1.0" encoding="windows-1252"?>${x}`, 'latin1'), 'windows-1252'],
  ]) {
    const d = decodeXml(buf)
    assert.equal(d.encoding, enc)
    assert.ok(d.text.includes('<Exec Command="a" />'), enc)
    // content.js reads a file the way its consumer does: an XML reader (.nuspec, .config, ...) like this;
    // everything else (MSBuild, AI agents, shells) by byte-order mark, else UTF-8 (1.1.0 release audit).
    assert.ok(textsOf('x.nuspec', buf).text.includes('<Exec'), `an XML reader's file decodes ${enc} the same way`)
    const bom = buf[0] === 0xef || buf[0] === 0xff || (buf[0] === 0 && buf[1] === 0 && buf[2] === 0xfe)
    if (bom || enc === 'windows-1252') assert.ok(decode(buf).includes('<Exec'), `BOM or ASCII: ${enc}`)
    else assert.ok(!decode(buf).includes('<Exec'), `no BOM: not UTF-16/32 to MSBuild or an agent (${enc})`)
  }
  assert.equal(sniffEncoding(utf32(x)), 'utf-32le')
  assert.equal(sniffEncoding(Buffer.from(x)), null)
  // Encodings that can't be read are reported, not guessed.
  assert.ok(decodeXml(Buffer.from(`<?xml version="1.0" encoding="utf-7"?>${x}`)).error)
  assert.ok(decodeXml(Buffer.from(`<?xml version="1.0" encoding="utf-16"?>${x}`)).error)
  // Supplementary characters survive UTF-32.
  assert.equal(decodeXml(utf32('<a>\u{1F600}</a>')).text, '<a>\u{1F600}</a>')
})

test('hostile input stays linear: every shape at 16 MiB in well under a few seconds', () => {
  const MB = 16 * 1024 * 1024
  const shapes = {
    'unclosed start tags': '<Target '.repeat(MB / 8),
    'nested tags': '<Target>'.repeat(MB / 8),
    'empty elements': `<P>${'<a/>'.repeat(150000)}${' '.repeat(MB - 600000)}</P>`,
    'unclosed comments': '<!--'.repeat(MB / 4),
    'unclosed CDATA': `<P>${'<![CDATA['.repeat(MB / 9)}`,
    'processing instructions': '<?'.repeat(MB / 2),
    ampersands: `<P>${'&'.repeat(MB)}</P>`,
    'entity runs': `<P>${'&amp;'.repeat(MB / 5)}</P>`,
    'quotes in attributes': `<P a="${'>'.repeat(MB)}"/>`,
    'many attributes': `<P ${'a="" '.repeat(MB / 6)}/>`,
    'long name': `<${'a'.repeat(MB)}/>`,
    'lt in text': `<P>${'<'.repeat(MB)}</P>`,
  }
  for (const [label, text] of Object.entries(shapes)) {
    const t = Date.now()
    parseXml(text)
    assert.ok(Date.now() - t < 4000, `${label}: ${Date.now() - t} ms`)
  }
})
