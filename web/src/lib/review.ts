/**
 * Helpers and reactive reader for the rule review on the Rules page.
 *
 * The review always belongs to the current draft. A draft generation counter
 * bumps synchronously whenever the draft mutates, so actions are never drawn
 * or run for an older draft.
 */

import { computed, onBeforeUnmount, ref, watch } from 'vue'

import { ApiError, api } from '@/lib/api'
import { errorMessage } from '@/lib/async'
import type { ReviewFinding, ReviewItem, Rule, RulesReviewReply } from '@/lib/types.gen'
import { useConfigStore } from '@/stores/config'

/** How long after the last edit the review is read again; the first read goes out at once. */
const READ_AFTER_MS = 400

/** Fallback delay when a 429 reply carries no Retry-After header. */
const RETRY_FALLBACK_S = 10

export type ReviewState = 'idle' | 'reading' | 'ready' | 'failed'

/** What the review does not check in v1. */
export const REVIEW_NOT_CHECKED =
  "Not checked here: rules covered by several earlier rules together, a later wider rule, system rules before a zone's rules, port forwards and their own accepts, NAT rules, proxy access lists, and DNS rules."

/** Warning shown beside move_above when moving a block covers the management ports. */
export const MOVE_LOCKOUT_WARN =
  'This can cut off your access to the router. Confirming after Apply is what keeps you in.'

/** Shown on a row if an action arrives for an older draft. */
export const STALE_DRAFT_NOTE = 'The draft changed. Checked again.'

/** Shown on the card when the review route answers 429 and a retry is scheduled. */
export const RATE_LIMIT_NOTE = 'The check will run again shortly.'

const SKIP_ORDER = [
  'disabled',
  'matches_nothing',
  'peer',
  'gateway',
  'unreadable_address',
  'unreadable_ports',
  'too_many_rules',
]

const SKIP_LABELS: Record<string, string> = {
  disabled: 'disabled',
  matches_nothing: 'matches nothing',
  peer: 'names a WireGuard peer',
  gateway: 'uses a gateway',
  unreadable_address: 'has an unreadable address',
  unreadable_ports: 'has ports that could not be read',
  too_many_rules: 'past the pair limit',
}

/** Stable key for one finding row. */
export function findingKey(f: ReviewFinding): string {
  const items = (f.items ?? []).map((i) => `${i.kind}:${i.id}`).join(',')
  return `${f.code}:${f.reason}:${items}`
}

/** Human-readable footer sentence for rules left out of the shadowing proof, or '' when none. */
export function notJudgedSummary(notJudged: Record<string, number> | null | undefined): string {
  if (!notJudged) return ''
  let total = 0
  const keys = Object.keys(notJudged).filter((k) => (notJudged[k] ?? 0) > 0)
  if (!keys.length) return ''
  const ordered = [
    ...SKIP_ORDER.filter((k) => keys.includes(k)),
    ...keys.filter((k) => !SKIP_ORDER.includes(k)).sort(),
  ]
  const parts: string[] = []
  for (const key of ordered) {
    const n = notJudged[key] ?? 0
    total += n
    parts.push(`${n} ${SKIP_LABELS[key] ?? key}`)
  }
  return `${total} ${total === 1 ? 'rule' : 'rules'} not judged (${parts.join(', ')}).`
}

/** Destination route for an item named by a finding. */
export function itemLink(item: ReviewItem): string {
  switch (item.kind) {
    case 'rule':
      return `/firewall/rules#${item.zone}`
    case 'portForward':
    case 'oneToOne':
      return '/firewall/nat'
    case 'upnp':
      return '/services/upnp'
    default:
      return '/firewall/rules'
  }
}

/** Short label for an item link. */
export function itemLabel(item: ReviewItem): string {
  switch (item.kind) {
    case 'rule':
      return `Rule ${item.id}`
    case 'portForward':
      return `Port forward ${item.id}`
    case 'oneToOne':
      return `1:1 NAT ${item.id}`
    case 'upnp':
      return 'UPnP'
    default:
      return item.id || item.kind
  }
}

/**
 * Moves rule `id` directly above rule `above` within their shared zone by
 * stepping it upward through the store's reorder. Returns true if it moved.
 */
export function moveRuleAbove(
  store: {
    rules: Rule[]
    rulesForZone: (zone: string) => Rule[]
    moveRule: (id: string, delta: number) => void
  },
  id: string,
  above: string,
): boolean {
  const target = store.rules.find((r) => r.id === id)
  if (!target) return false
  const zoneRules = store.rulesForZone(target.zone)
  const from = zoneRules.findIndex((r) => r.id === id)
  const to = zoneRules.findIndex((r) => r.id === above)
  if (from === -1 || to === -1 || from <= to) return false
  for (let step = from; step > to; step--) store.moveRule(id, -1)
  return true
}

/**
 * Posts the rule review for the current draft, debounced on edits, and tracks
 * the draft generation so actions can never run on stale findings.
 */
export function useRulesReview() {
  const config = useConfigStore()
  const report = ref<RulesReviewReply | null>(null)
  const state = ref<ReviewState>('idle')
  const error = ref('')
  const retrying = ref(false)
  const draftGen = ref(0)
  const fetchedGen = ref(-1)

  let timer = 0
  let call: AbortController | null = null
  let inFlightGen = -1

  const actionsReady = computed(
    () =>
      state.value === 'ready' &&
      !retrying.value &&
      draftGen.value > 0 &&
      fetchedGen.value === draftGen.value,
  )

  function cancel() {
    window.clearTimeout(timer)
    timer = 0
    call?.abort()
    call = null
    inFlightGen = -1
    retrying.value = false
  }

  async function read(mine: number) {
    const draft = config.draft
    if (!draft || mine !== draftGen.value) return
    const own = new AbortController()
    call = own
    inFlightGen = mine
    try {
      const reply = await api.rulesReview(draft, own.signal)
      if (mine !== draftGen.value) return
      retrying.value = false
      report.value = reply
      fetchedGen.value = mine
      error.value = ''
      state.value = 'ready'
    } catch (e) {
      if (mine !== draftGen.value || own.signal.aborted) return
      if (e instanceof ApiError && e.status === 429) {
        retrying.value = true
        error.value = ''
        if (fetchedGen.value === mine) fetchedGen.value = -1
        state.value = 'reading'
        const waitSec = e.retryAfter > 0 ? e.retryAfter : RETRY_FALLBACK_S
        timer = window.setTimeout(() => {
          timer = 0
          void read(mine)
        }, waitSec * 1000)
        return
      }
      retrying.value = false
      report.value = null
      fetchedGen.value = -1
      error.value =
        e instanceof ApiError && e.status === 422
          ? 'The draft does not pass the router checks yet, so its rules cannot be reviewed.'
          : `The review could not be read. ${errorMessage(e)}`
      state.value = 'failed'
    } finally {
      if (call === own) {
        call = null
        inFlightGen = -1
      }
    }
  }

  /** Immediately runs a review for the latest draft if one is pending on the debounce timer. */
  function recheck() {
    if (!config.draft || retrying.value) return
    const mine = draftGen.value
    if (fetchedGen.value === mine || inFlightGen === mine) return
    window.clearTimeout(timer)
    timer = 0
    state.value = 'reading'
    void read(mine)
  }

  // flush: 'sync' increments draftGen before any DOM event handler can run
  // against findings from the previous draft.
  watch(
    () => config.draft,
    (draft) => {
      cancel()
      draftGen.value++
      if (!draft) {
        report.value = null
        fetchedGen.value = -1
        error.value = ''
        state.value = 'idle'
        return
      }
      const first = state.value === 'idle'
      state.value = 'reading'
      const mine = draftGen.value
      if (first) void read(mine)
      else timer = window.setTimeout(() => void read(mine), READ_AFTER_MS)
    },
    { deep: true, immediate: true, flush: 'sync' },
  )

  onBeforeUnmount(cancel)

  return { report, state, error, retrying, draftGen, fetchedGen, actionsReady, recheck }
}
