/**
 * The status report as the router sends it: sections of items, an attention
 * list, and the AI summary when one was made. Every string is text for the
 * page to show as it is, and none is ever markup.
 */

export type ReportLevel = 'warn' | 'info' | 'ok'

/** How far back an on-demand report looks. */
export type ReportWindow = '24h' | '7d'

export interface ReportItem {
  id: string
  level: ReportLevel
  text: string
  /** Shown in the full view only: an error string, say. */
  detail?: string
}

export interface ReportSection {
  id: string
  title: string
  level: ReportLevel
  items: ReportItem[] | null
  /** Items the section left out to stay short. */
  more?: number
}

export interface ReportPick {
  /** An item id. */
  item: string
  why: string
}

export interface ReportSummary {
  state: 'ok' | 'failed'
  /** Why a summary failed, as a code. */
  reason?: string
  model?: string
  headline?: string
  text?: string
  picks?: ReportPick[] | null
  at?: string
}

/** A report in its full view: what the Dashboard dialog shows. */
export interface StatusReport {
  id: string
  at: string
  from: string
  to: string
  /** The window's label as the server words it, such as "24 hours" or "7 days". */
  window: string
  /** The router's name. */
  router?: string
  trigger: 'daily' | 'run-now' | 'manual'
  /** Who ran it; the router sends it to admins only. */
  by?: string
  title: string
  level: ReportLevel
  sections: ReportSection[] | null
  /** Item ids, the ones that need a look first. */
  attention: string[] | null
  summary?: ReportSummary | null
}

/** One line of the list of kept reports. */
export interface ReportEntry {
  id: string
  at: string
  window?: string
  trigger: StatusReport['trigger']
  level: ReportLevel
  title: string
  summarised: boolean
}

/** The exact text a summary would send, and its hash. */
export interface ReportOutgoing {
  system: string
  user: string
  hash: string
}

/** The answer to a summary asked for with a hash that no longer matches. */
export interface ReportStale {
  error: string
  code: string
  preview: ReportOutgoing
}

/** The days on which the router's clock skips or repeats a time of day, as YYYY-MM-DD. */
export interface ReportTimeCheck {
  skipped?: string
  repeated?: string
}

export const WINDOWS: readonly { value: ReportWindow; label: string }[] = Object.freeze([
  { value: '24h', label: 'Last 24 hours' },
  { value: '7d', label: 'Last 7 days' },
])

/** What a level says in a badge, and the badge's colour. */
export const LEVELS: Record<ReportLevel, { word: string; tone: string }> = {
  warn: { word: 'attention', tone: 'badge-warn' },
  info: { word: 'info', tone: '' },
  ok: { word: 'ok', tone: 'badge-ok' },
}

/** What started a report, in the words of the card's list. */
export const TRIGGERS: Record<StatusReport['trigger'], string> = {
  daily: 'daily',
  'run-now': 'run now',
  manual: 'on demand',
}

/** A report's items by their ids. */
export function itemsById(report: StatusReport) {
  const out = new Map<string, ReportItem>()
  for (const section of report.sections ?? []) {
    for (const item of section.items ?? []) out.set(item.id, item)
  }
  return out
}

/**
 * The attention list as items, each with what the model said of it when the
 * summary picked it. An id no section holds is left out.
 */
export function attentionOf(report: StatusReport) {
  const items = itemsById(report)
  const why = new Map<string, string>()
  const summary = report.summary
  if (summary?.state === 'ok') {
    for (const pick of summary.picks ?? []) why.set(pick.item, pick.why)
  }
  return (report.attention ?? []).flatMap((id) => {
    const item = items.get(id)
    return item ? [{ item, why: why.get(id) ?? '' }] : []
  })
}

/** A calendar day, as the router writes one, in the browser's own words for it. */
export function formatDay(day: string) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(day)
  if (!m) return day
  const date = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]))
  return Number.isNaN(date.getTime())
    ? day
    : date.toLocaleDateString(undefined, { dateStyle: 'long' })
}
