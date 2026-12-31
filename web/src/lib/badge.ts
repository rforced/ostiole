/**
 * The colour of a badge, from the word it says: whether what it reports is
 * fine. Services say running, stopped or off; links up or down; tunnels
 * connected or disconnected; the clock synchronised or not, and each time
 * server by the words SOURCE_WORDS in lib/ntpStatus.ts gives it. A word not
 * here is neutral: disabled, off, offline, quiet, probing.
 */
const OK = new Set([
  'running',
  'up',
  'connected',
  'online',
  'loaded',
  'healthy',
  'active',
  'synchronised',
  'in use',
  'agrees',
  'issued',
  'current',
  'passed',
  'on',
])
const WARN = new Set([
  'stopped',
  'down',
  'no carrier',
  'absent',
  'disconnected',
  'inactive',
  'missing',
  'not synchronised',
  'no answer',
  'unsteady',
  'waiting',
  'too few answers',
  'too far',
  'stale',
  'expired',
  'expires soon',
  'no address',
  'not connected',
  'removed',
  'needs a login',
])
const BAD = new Set(['failed', 'failing', 'error', 'wrong time'])

/**
 * @param word what the badge says
 */
export function tone(word: string): string {
  if (OK.has(word)) return 'badge-ok'
  if (WARN.has(word)) return 'badge-warn'
  if (BAD.has(word)) return 'badge-bad'
  return ''
}

/**
 * A rule's action, coloured by the verdict: that a rule matched says
 * nothing on its own about whether the packet got through.
 */
export function actionTone(action: string): string {
  if (action === 'accept') return 'badge-ok'
  if (action === 'reject') return 'badge-warn'
  if (action === 'drop') return 'badge-bad'
  return ''
}
