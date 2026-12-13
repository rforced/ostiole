/**
 * What the router's own checks say about a draft: each risk with the codes it
 * carries, how bad the worst of them is, and the fixed sentences the page
 * prints around the list. None of it comes from the model.
 */

import type { Risk } from '@/lib/types.gen'

export type RiskLevel = 'warning' | 'note'

/** The codes that only say what a change closes or lets through in an inside zone. */
const NOTES = new Set(['closes', 'opens'])

const LABELS: Record<string, string> = {
  opens_wan: 'Opens the WAN',
  may_lock_out: 'May lock you out',
  any_to_any: 'Any to any',
  router_itself: 'Reaches the router',
  closes: 'Closes',
  opens: 'Opens',
}

/** The line that ends the risk list: what the checks leave out. */
export const NOT_CHECKED =
  "Not checked here: rules moved up or down, changes to the interface you manage this router through, and the proxy's access lists. Confirming after Apply is what keeps you in."

/** The line after the model's text when a check above found a way to lose access or open the WAN. */
export const CHECKS_COUNT = "Ostiole's checks above count, whatever this text says."

/** The line after the model's text when the checks above did not run for this draft. */
export const CHECKS_FAILED = "Ostiole's checks did not run for this draft."

/** Whether a code is only a note. A code the page does not know reads wide, as a warning. */
export const isNoteCode = (code: string) => NOTES.has(code)

/** A code the page has no word for reads wide: a warning under its own name. */
export const codeLabel = (code: string) => LABELS[code] ?? code

export function levelOf(r: Risk): RiskLevel {
  const codes = r.codes ?? []
  return codes.length > 0 && codes.every((c) => NOTES.has(c)) ? 'note' : 'warning'
}

/** The order the list reads in: a way to lose access first, then the other warnings, then the notes. */
function rank(r: Risk) {
  const codes = r.codes ?? []
  if (codes.includes('may_lock_out')) return 0
  if (codes.includes('opens_wan')) return 1
  return levelOf(r) === 'warning' ? 2 : 3
}

export function sorted(risks: Risk[]): Risk[] {
  return risks
    .map((r, i) => ({ r, i }))
    .sort((a, b) => rank(a.r) - rank(b.r) || a.i - b.i)
    .map((x) => x.r)
}

/** How many risks there are and how bad the worst is; null when there are none. */
export function summary(risks: Risk[]): { count: number; level: RiskLevel } | null {
  if (risks.length === 0) return null
  return {
    count: risks.length,
    level: risks.some((r) => levelOf(r) === 'warning') ? 'warning' : 'note',
  }
}

/** Whether any risk is one the fixed line after the model's text answers. */
export const losesAccessOrOpens = (risks: Risk[]) =>
  risks.some((r) => r.codes?.includes('may_lock_out') || r.codes?.includes('opens_wan'))
