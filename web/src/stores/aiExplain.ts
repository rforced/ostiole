import { defineStore } from 'pinia'
import { computed, ref, watch } from 'vue'

import { ApiError, api } from '@/lib/api'
import { errorMessage } from '@/lib/async'
import type {
  AiExplainPoint,
  AiExplainReply,
  AiExplainRequest,
  AiPreviewReply,
  AiStaleReply,
  AiUsage,
  Config,
} from '@/lib/types.gen'
import { refusal, useAiStore } from '@/stores/ai'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'

/** What an explanation is about: one rule, one alias, the system rules, the draft as a whole, its rule review, or one firewall log entry. */
export type ExplainKind = 'rule' | 'alias' | 'system' | 'draft' | 'review' | 'log'

/** Identifies one firewall log entry by its sequence number and timestamp as the list gave them. */
export interface ExplainLogTarget {
  seq: number
  time: string
}

/** Stable cache key segment for a log entry target. */
export const logTargetKey = (e: ExplainLogTarget) => `${e.seq}:${e.time}`

/** Ostiole's own checks for one item, and whether they have been read. */
export interface FactsEntry {
  state: 'idle' | 'reading' | 'read' | 'failed'
  checks: string[]
  error: string
}

/** Fallback pause before loadFacts retries once after risks_busy when Retry-After is absent (ms). */
export const RISKS_RETRY_MS = 500
/** Cap on Retry-After for loadFacts's single risks_busy retry (ms). */
export const RISKS_RETRY_MAX_MS = 10_000

const risksRetryMs = (retryAfter: number) =>
  retryAfter > 0 ? Math.min(retryAfter * 1000, RISKS_RETRY_MAX_MS) : RISKS_RETRY_MS

const IDLE_FACTS: FactsEntry = { state: 'idle', checks: [], error: '' }

function pause(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal?.aborted) {
      resolve()
      return
    }
    let timer = 0
    const done = () => {
      window.clearTimeout(timer)
      signal?.removeEventListener('abort', done)
      resolve()
    }
    timer = window.setTimeout(done, ms)
    signal?.addEventListener('abort', done, { once: true })
  })
}

/** How one explanation ended, as the panel shows it. `facts` are the router's own notes, never the model's. */
export type ExplainOutcome =
  | {
      status: 'explained'
      model: string
      summary: string
      points: AiExplainPoint[]
      caveats: string[]
      suggestions: AiExplainPoint[]
      facts: string[]
      truncated: boolean
      cut: boolean
      usage?: AiUsage
    }
  | { status: 'failed'; text: string; facts: string[] }

const FAILED: Record<string, string> = {
  refused: "The model's provider declined to answer.",
  truncated_reply: 'The model ran out of room before it finished.',
  bad_reply: "The model's answer could not be read.",
}

const CHANGED =
  'What would be sent changed since you read it. Read the new text, then explain again.'

const NOTHING =
  'Nothing here can be sent. The draft changes only values that never leave the router, such as a password or a key.'

const sentence = (text: string) => {
  const t = text.trim()
  return `${t.charAt(0).toUpperCase()}${t.slice(1)}${/[.!?]$/.test(t) ? '' : '.'}`
}

function refused(e: ApiError, kind: ExplainKind, { facts = false, readOnly = false } = {}) {
  if (e.status === 409 && e.code === 'logs_off') {
    return 'Sending firewall log lines to the AI assistant is turned off. An administrator can turn it on under System › General.'
  }
  if (e.status === 404 && e.code === 'entry_gone') {
    return 'That log entry is no longer in memory.'
  }
  if (e.status === 400 && e.code === 'not_explainable') {
    return 'Only blocked packets with addresses can be explained.'
  }
  if (e.status === 404 && e.code === 'no_such_item') {
    if (facts && readOnly && kind !== 'alias') {
      return 'That rule is not in the saved configuration.'
    }
    return `That ${kind === 'alias' ? 'alias' : 'rule'} is not in the draft.`
  }
  if (e.status === 400 && e.code === 'nothing_to_explain') {
    return kind === 'review' ? 'There are no findings to explain.' : NOTHING
  }
  if (e.status === 422) {
    if (kind === 'draft') {
      return 'The draft does not pass the router checks yet, so it cannot be explained.'
    }
    if (kind === 'review') {
      return 'The draft does not pass the router checks yet, so the rule review cannot be explained.'
    }
    return 'The draft does not pass the router checks yet, so the system rules cannot be explained.'
  }
  return facts ? refusal(e, 'Too many requests') : refusal(e)
}

function take(r: AiExplainReply): ExplainOutcome {
  const facts = r.facts ?? []
  if (r.status !== 'explained') {
    const why = FAILED[r.reason ?? ''] ?? 'The answer could not be used.'
    return { status: 'failed', text: `The explanation could not be made. ${why}`, facts }
  }
  return {
    status: 'explained',
    model: r.model,
    summary: r.summary,
    points: r.points ?? [],
    caveats: r.caveats ?? [],
    suggestions: r.suggestions ?? [],
    facts,
    truncated: r.truncated,
    cut: r.cut,
    usage: r.usage,
  }
}

/** The draft as one string with object keys in one order, so a dialog that rebuilds an item is no change. */
export function fingerprint(v: unknown) {
  return JSON.stringify(v, (_, x: unknown) =>
    x && typeof x === 'object' && !Array.isArray(x)
      ? Object.fromEntries(Object.entries(x).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
      : x,
  )
}

const keyOf = (kind: ExplainKind, target: string, log?: ExplainLogTarget | null) =>
  `${kind}:${kind === 'log' && log ? logTargetKey(log) : target}`

/**
 * What the model said about a rule, an alias, the system rules or the whole
 * of the draft, and the text a person read before asking. Memory only: all of it is
 * dropped when the draft changes and when the account changes or signs out,
 * so what is shown always belongs to the draft on the screen. Nothing here
 * reaches the endpoint except explain, which a person asks for.
 */
export const useAiExplainStore = defineStore('aiExplain', () => {
  const config = useConfigStore()
  const auth = useAuthStore()
  const ai = useAiStore()
  const results = ref<Record<string, ExplainOutcome>>({})
  const previews = ref<Record<string, AiPreviewReply>>({})
  /** Ostiole's own checks on an item, read from any reply that carries them. */
  const facts = ref<Record<string, FactsEntry>>({})
  const activeLoad = new Map<string, number>()
  let loadSeq = 0
  /** Moves whenever draft-bound explanations are dropped, so a panel can end what it was waiting for. */
  const generation = ref(0)
  /** Moves with `generation`, and also when what is saved changes, which only the draft's explanation depends on. */
  const draftGeneration = ref(0)
  /** Moves only on sign-out or when the log dialog closes, so draft edits never drop a log explanation. */
  const logGeneration = ref(0)
  const genOf = (kind: ExplainKind) =>
    kind === 'draft'
      ? draftGeneration.value
      : kind === 'log'
        ? logGeneration.value
        : generation.value
  const isLogKey = (k: string) => k.startsWith('log:')
  /** Draft-bound calls in flight, which belong to the draft as it was when they went out. */
  let draftCalls = 0
  /** The draft that what is held belongs to; set when the first draft-bound thing is held. */
  let baseline = ''

  const holdingDraft = () =>
    draftCalls > 0 ||
    Object.keys(results.value).some((k) => !isLogKey(k)) ||
    Object.keys(previews.value).some((k) => !isLogKey(k)) ||
    Object.keys(facts.value).some((k) => !isLogKey(k))

  function dropWhere(match: (k: string) => boolean) {
    for (const k of Object.keys(results.value)) {
      if (match(k)) delete results.value[k]
    }
    for (const k of Object.keys(previews.value)) {
      if (match(k)) delete previews.value[k]
    }
    for (const k of Object.keys(facts.value)) {
      if (match(k)) delete facts.value[k]
    }
    for (const k of activeLoad.keys()) {
      if (match(k)) activeLoad.delete(k)
    }
  }

  function resetDraft() {
    dropWhere((k) => !isLogKey(k))
    baseline = ''
    generation.value++
    draftGeneration.value++
  }

  function resetLog() {
    dropWhere(isLogKey)
    logGeneration.value++
  }

  function reset() {
    results.value = {}
    previews.value = {}
    facts.value = {}
    activeLoad.clear()
    baseline = ''
    generation.value++
    draftGeneration.value++
    logGeneration.value++
  }

  // The draft is compared in full only while something draft-bound is held, and only when it changes.
  watch(
    () => config.edits,
    () => {
      if (holdingDraft() && fingerprint(config.draft) !== baseline) resetDraft()
    },
  )
  watch(
    () => (auth.user ? `${auth.user.username}\n${auth.user.role}` : ''),
    () => reset(),
  )
  // An explanation of the draft compares it with what is saved. When that moves, as it does once an apply is
  // confirmed, the old text is about something else.
  watch(
    () => config.saved,
    () => {
      const k = keyOf('draft', '')
      delete results.value[k]
      delete previews.value[k]
      delete facts.value[k]
      activeLoad.delete(k)
      draftGeneration.value++
    },
  )

  function setFacts(key: string, checks: string[]) {
    activeLoad.delete(key)
    facts.value[key] = { state: 'read', checks, error: '' }
  }

  function outcome(
    kind: ExplainKind,
    target = '',
    log?: ExplainLogTarget | null,
  ): ExplainOutcome | null {
    return results.value[keyOf(kind, target, log)] ?? null
  }

  function previewOf(
    kind: ExplainKind,
    target = '',
    log?: ExplainLogTarget | null,
  ): AiPreviewReply | null {
    return previews.value[keyOf(kind, target, log)] ?? null
  }

  function factsOf(kind: ExplainKind, target = '', log?: ExplainLogTarget | null): FactsEntry {
    return facts.value[keyOf(kind, target, log)] ?? IDLE_FACTS
  }

  function forget(kind: ExplainKind, target = '', log?: ExplainLogTarget | null) {
    delete results.value[keyOf(kind, target, log)]
  }

  function hidePreview(kind: ExplainKind, target = '', log?: ExplainLogTarget | null) {
    delete previews.value[keyOf(kind, target, log)]
  }

  function request(
    kind: ExplainKind,
    target: string,
    draft: Config,
    previewHash?: string,
  ): AiExplainRequest {
    return {
      kind,
      config: draft,
      ...(target ? { target } : {}),
      ...(previewHash ? { previewHash } : {}),
    }
  }

  function logRequest(log: ExplainLogTarget, previewHash?: string): AiExplainRequest {
    return {
      kind: 'log',
      seq: log.seq,
      time: log.time,
      ...(previewHash ? { previewHash } : {}),
    }
  }

  function previewBody(kind: ExplainKind, target: string, log?: ExplainLogTarget) {
    if (kind === 'log') {
      if (!log) throw new Error('No log entry to explain.')
      return { body: logRequest(log), key: keyOf(kind, target, log) }
    }
    const draft = config.draft
    if (!draft) throw new Error('No draft to explain.')
    if (!baseline || !holdingDraft()) baseline = fingerprint(draft)
    return { body: request(kind, target, draft), key: keyOf(kind, target) }
  }

  /**
   * Reads Ostiole's own checks on an item from the preview, for every role and
   * with the assistant off. Sends nothing to the model and opens no preview.
   * Retries once after Retry-After (capped) on risks_busy, and never overwrites
   * checks that have already been read on failure.
   */
  async function loadFacts(
    kind: ExplainKind,
    target = '',
    signal?: AbortSignal,
    log?: ExplainLogTarget,
  ): Promise<void> {
    if (signal?.aborted) return
    let req: ReturnType<typeof previewBody>
    try {
      req = previewBody(kind, target, log)
    } catch (e) {
      const key = keyOf(kind, target, log)
      if (facts.value[key]?.state !== 'read') {
        facts.value[key] = { state: 'failed', checks: [], error: errorMessage(e) }
      }
      return
    }
    const { body, key } = req
    const gen = genOf(kind)
    const token = ++loadSeq
    activeLoad.set(key, token)
    if (facts.value[key]?.state !== 'read') {
      facts.value[key] = { state: 'reading', checks: [], error: '' }
    }
    const current = () => !signal?.aborted && gen === genOf(kind) && activeLoad.get(key) === token
    const clearReading = () => {
      if (activeLoad.get(key) !== token) return
      activeLoad.delete(key)
      if (facts.value[key]?.state === 'reading') delete facts.value[key]
    }
    signal?.addEventListener('abort', clearReading, { once: true })
    if (kind !== 'log') draftCalls++
    try {
      for (let attempt = 0; ; attempt++) {
        try {
          const reply = await api.ai.explainPreview(body, signal)
          if (current()) setFacts(key, reply.facts ?? [])
          return
        } catch (e) {
          if (!current()) return
          if (
            attempt === 0 &&
            e instanceof ApiError &&
            e.status === 429 &&
            e.code === 'risks_busy'
          ) {
            await pause(risksRetryMs(e.retryAfter), signal)
            if (!current()) return
            continue
          }
          if (facts.value[key]?.state !== 'read') {
            facts.value[key] = {
              state: 'failed',
              checks: [],
              error:
                e instanceof ApiError
                  ? refused(e, kind, { facts: true, readOnly: auth.readOnly })
                  : sentence(errorMessage(e)),
            }
          }
          return
        }
      }
    } finally {
      signal?.removeEventListener('abort', clearReading)
      clearReading()
      if (kind !== 'log') draftCalls--
    }
  }

  /** Asks what would be sent and keeps it for the panel. Sends nothing. A failure is thrown as one sentence. */
  async function preview(
    kind: ExplainKind,
    target = '',
    signal?: AbortSignal,
    log?: ExplainLogTarget,
  ) {
    const { body, key } = previewBody(kind, target, log)
    const gen = genOf(kind)
    if (kind !== 'log') draftCalls++
    try {
      const reply = await api.ai.explainPreview(body, signal)
      if (!signal?.aborted && gen === genOf(kind)) {
        setFacts(key, reply.facts ?? [])
        if (reply.text) {
          previews.value[key] = reply
        } else {
          // Only the notes came back: the assistant was turned off since the settings were read.
          void ai.loadSettings({ fresh: true }).catch(() => {})
        }
      }
    } catch (e) {
      if (signal?.aborted || gen !== genOf(kind)) return
      throw new Error(e instanceof ApiError ? refused(e, kind) : sentence(errorMessage(e)), {
        cause: e,
      })
    } finally {
      if (kind !== 'log') draftCalls--
    }
  }

  /**
   * Asks for the explanation. Resolves to a fresh preview when what would go
   * out changed since the one the person read, which sends nothing and is
   * kept as the preview; otherwise to null, with the outcome set. A request
   * that was aborted, or that outlived its draft or its account, leaves
   * things as they were.
   */
  async function explain(
    kind: ExplainKind,
    target = '',
    previewHash?: string,
    signal?: AbortSignal,
    log?: ExplainLogTarget,
  ): Promise<AiPreviewReply | null> {
    let body: AiExplainRequest
    if (kind === 'log') {
      if (!log) return null
      body = logRequest(log, previewHash)
    } else {
      const draft = config.draft
      if (!draft) return null
      body = request(kind, target, draft, previewHash)
    }
    if (kind !== 'log' && config.draft && (!baseline || !holdingDraft())) {
      baseline = fingerprint(config.draft)
    }
    const gen = genOf(kind)
    const key = keyOf(kind, target, log)
    const keep = (o: ExplainOutcome) => {
      if (gen === genOf(kind)) results.value[key] = o
    }
    if (kind !== 'log') draftCalls++
    try {
      const reply = await api.ai.explain(body, signal)
      if (signal?.aborted || gen !== genOf(kind)) return null
      const out = take(reply)
      results.value[key] = out
      setFacts(key, reply.checks ?? [])
    } catch (e) {
      if (signal?.aborted || gen !== genOf(kind)) return null
      const fresh = e instanceof ApiError && e.status === 409 && e.code === 'stale_preview'
      const newer = fresh ? (e.body as AiStaleReply | null)?.preview : undefined
      if (newer) {
        previews.value[key] = newer
        setFacts(key, newer.facts ?? [])
        return newer
      }
      keep({
        status: 'failed',
        text: fresh
          ? CHANGED
          : e instanceof ApiError
            ? refused(e, kind)
            : sentence(errorMessage(e)),
        facts: [],
      })
    } finally {
      if (kind !== 'log') draftCalls--
    }
    return null
  }

  return {
    generation,
    draftGeneration,
    logGeneration,
    outcome,
    previewOf,
    factsOf,
    loadFacts,
    forget,
    hidePreview,
    preview,
    explain,
    resetLog,
    reset,
  }
})

/**
 * Whether the page may offer Explain: for an operator or an admin, while the
 * assistant is on. Reads the assistant's settings once a person that may is
 * signed in, as the Ask AI button does; a router with no assistant shows no
 * button. The shell mounts before the session is known, so this waits for it
 * instead of reading on mount: a viewer, or a visitor to the sign-in page,
 * never asks.
 */
export function useCanExplain() {
  const auth = useAuthStore()
  const ai = useAiStore()
  watch(
    () => auth.loggedIn && !auth.readOnly,
    async (may) => {
      if (!may || ai.settings) return
      try {
        await ai.loadSettings()
      } catch {
        /* no assistant here, so no button */
      }
    },
    { immediate: true },
  )
  return computed(() => auth.loggedIn && !auth.readOnly && ai.ready)
}

/**
 * Whether the Log page may offer "Why was this blocked": for an operator or
 * an admin while both the assistant and the log-lines switch are on.
 */
export function useCanExplainLogs() {
  const auth = useAuthStore()
  const ai = useAiStore()
  watch(
    () => auth.loggedIn && !auth.readOnly,
    async (may) => {
      if (!may || ai.settings) return
      try {
        await ai.loadSettings()
      } catch {
        /* no assistant here, so no button */
      }
    },
    { immediate: true },
  )
  return computed(() => auth.loggedIn && !auth.readOnly && ai.logsReady)
}
