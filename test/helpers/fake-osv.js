// A stand-in for osv-scanner in unit tests: records the arguments it was given and prints a canned JSON
// report (see fake-tool.js). Generated at test time in a temp folder, never committed. POSIX only.

import { fakeTool } from './fake-tool.js'

/**
 * @param {object} report  what osv-scanner should print (its --format json shape)
 * @param {number} [exitCode]  1 means "vulnerabilities found", like the real tool
 */
export async function fakeOsv(report = { results: [] }, exitCode = 1) {
  const tool = await fakeTool('osv-scanner', { '*': { stdout: JSON.stringify(report), exitCode } })
  return { bin: tool.bin, calls: tool.calls, cleanup: tool.cleanup }
}
