import { defineStore } from 'pinia'
import { computed, ref } from 'vue'

import { ApiError, api } from '@/lib/api'
import { errorMessage } from '@/lib/async'
import { useConfigStore } from '@/stores/config'
import type {
  AiAskReply,
  AiModelsReply,
  AiPreviewReply,
  AiSettingsReply,
  AiSettingsRequest,
  AiStaleReply,
  AiTestReply,
  AiUsage,
  Alias,
  Config,
  Flag,
  Issue,
  OutboundRule,
  PortForward,
  Rule,
} from '@/lib/types.gen'

export type ItemKind = 'alias' | 'rule' | 'portForward' | 'outboundRule'
export type ProposedValue = Alias | Rule | PortForward | OutboundRule

/** Where a rule names a proposed alias: its side, its field, and the alias item. */
export interface AliasRef {
  side: 'source' | 'destination'
  field: 'alias' | 'portAlias'
  item: number
}

/** One item of a proposal. `value` is what its editor opens with, and stays the same object. */
export interface ProposedItem {
  kind: ItemKind
  value: ProposedValue
  /** For a rule: 'top', a rule id, 'bottom', or empty for the end. */
  placeAfter: string
  flags: Flag[]
  invented: string[]
  /** Went through its editor. Whether it is still in the draft is `isAdded`. */
  added: boolean
  /** For a rule: the proposed aliases it names, by item and not by name. */
  refs: AliasRef[]
}

export type Outcome =
  | {
      status: 'proposal'
      model: string
      explanation: string
      warnings: string[]
      truncated: boolean
      usage?: AiUsage
    }
  | { status: 'empty'; explanation: string; model: string; truncated: boolean; usage?: AiUsage }
  | { status: 'invalid'; issues: Issue[] }
  | { status: 'failed' | 'error'; text: string }

const FAILED: Record<string, string> = {
  bad_reply: "The model's answer could not be read.",
  bad_reference: "The model's answer pointed at something that does not exist.",
  truncated_reply: 'The model ran out of room before it finished.',
  refused: "The model's provider declined to answer.",
}

const sentence = (text: string) => {
  const t = text.trim()
  return `${t.charAt(0).toUpperCase()}${t.slice(1)}${/[.!?]$/.test(t) ? '' : '.'}`
}

/** A wait in the unit a person says it in: seconds under a minute, minutes under an hour. */
function waitText(seconds: number) {
  const unit = (n: number, one: string) => `${n} ${one}${n === 1 ? '' : 's'}`
  if (seconds < 60) return unit(seconds, 'second')
  const minutes = Math.ceil(seconds / 60)
  return minutes < 60 ? unit(minutes, 'minute') : unit(Math.ceil(minutes / 60), 'hour')
}

const ADMIN = 'An administrator can check it under System › General.'
const ADMIN_ADDRESS = 'An administrator can check its address under System › General.'

/** What the Ask dialog says while the assistant is not on. */
export const OFF_TEXT = 'The AI assistant is turned off.'

/** What a person is told of a refused ask. The dialog names the host, never the address or the key, so these point at an admin. */
const REFUSED: Record<string, string> = {
  ai_off: OFF_TEXT,
  not_set_up:
    'The AI assistant is not set up. An administrator can finish it under System › General.',
  auth: `The endpoint did not accept the key, or needs one. ${ADMIN}`,
  model_unavailable: `The endpoint does not know this model. ${ADMIN}`,
  request_refused:
    'The endpoint refused the request. An administrator can test it under System › General.',
  endpoint_refused: `This router does not send questions to the endpoint's address. ${ADMIN}`,
  unknown_host: `The endpoint's name does not resolve. ${ADMIN_ADDRESS}`,
  timeout: 'The endpoint did not answer in time.',
  too_large: `The request is larger than this model accepts. ${ADMIN}`,
  ask_busy: 'A question from this account is still waiting for its answer.',
  ask_busy_router: 'The assistant is busy with other questions. Try again shortly.',
  review_busy: 'A rule review is already running. Try again in a moment.',
  risks_busy: 'A risk check is already running. Try again in a moment.',
  log_analysis_ai_off:
    'AI log analysis is turned off. An administrator can turn it on under System › General.',
  log_analysis_busy: 'A log analysis from this account is already running. Try again in a moment.',
  log_analysis_busy_router: 'Another log analysis is already running. Try again in a moment.',
  analysis_busy: 'An AI analysis of this run is already being made.',
}

/** What a refused ask or explanation says, by the code the router answered with. */
export function refusal(e: ApiError, tooMany = 'Too many questions') {
  const text = REFUSED[e.code]
  if (text) return text
  if (e.status === 429) {
    return `${tooMany}. Try again in ${e.retryAfter > 0 ? waitText(e.retryAfter) : 'a minute'}.`
  }
  return sentence(e.message)
}

/** Shown for a certificate the router does not trust, wherever the endpoint is called. */
export const SELF_SIGNED =
  'A server with a self-signed certificate is refused. Use http with its private address, or give it a certificate from a public authority.'

/**
 * One sentence for each way a call to the endpoint fails, by the reason
 * POST /test names. A save, a model list and a test that meet the same
 * failure say the same thing, whatever the server's own words were.
 */
const FAILURE: Record<string, string> = {
  auth: 'The endpoint refused the key.',
  quota: 'The endpoint says the account is out of credit.',
  model: 'The endpoint does not know this model, or its address is wrong.',
  too_small: "The model's context is smaller than an answer needs.",
  request_refused:
    'The endpoint refused the request. The model may not accept this request or its reply token limit.',
  endpoint_refused:
    'This router does not send to that address. The router itself, loopback and link-local addresses are refused, and plain http only works for a private address.',
  certificate: SELF_SIGNED,
  bad_reply: 'The model answered, but not in the reply format. Try another model.',
  unknown_host: "The endpoint's name does not resolve. Check its address.",
  upstream: 'The endpoint did not answer properly.',
  timeout: 'The endpoint did not answer in time.',
  canceled: 'The request was cancelled.',
}

/** The reasons whose error code is worded differently. */
const REASON_OF_CODE: Record<string, string> = { key_refused: 'auth', model_refused: 'model' }

/**
 * A failure by its reason. An endpoint that answers 401 to a call that sent no
 * key wants one; it did not refuse a key.
 */
export function failureText(reason: string, keyless = false, highEffort = false) {
  if (reason === 'auth' && keyless) return 'The endpoint wants a key.'
  if (reason === 'too_small' && highEffort) {
    return "The model's context is smaller than an answer needs at this reasoning effort; try a lower effort."
  }
  return FAILURE[reason]
}

const CHANGED = 'These settings changed elsewhere. Check them and try again.'

/**
 * The codes that say the card's copy of the settings is out of date. Test and
 * Load models are offered only for settings that hold what they need, so
 * a refusal for want of it means another admin changed them.
 */
const STALE = new Set(['settings_changed', 'not_set_up', 'no_endpoint'])

/** Whether a failure says the settings the card shows are no longer the saved ones. */
export const staleSettings = (e: unknown) => e instanceof ApiError && STALE.has(e.code)

const SETTINGS_REFUSED: Record<string, string> = {
  settings_changed: CHANGED,
  not_set_up: CHANGED,
  no_endpoint: CHANGED,
  models_busy: 'The models are already being loaded. Try again in a moment.',
}

/** What the server read out of an upstream failure: the status the endpoint answered, and its request id. */
function answered(message: string) {
  const status = /HTTP (\d{3})/.exec(message)?.[1]
  if (!status) return ''
  const id = /\(request ([A-Za-z0-9._-]+)\)/.exec(message)?.[1]
  return ` It answered HTTP ${status}${id ? ` (request ${id})` : ''}.`
}

/**
 * A failed settings call as a sentence for the card. `saved` is a save, whose
 * 502 left everything as it was; `keyless` says no key went with the call;
 * `highEffort` says the call ran at medium or high reasoning effort.
 */
export function settingsText(
  e: unknown,
  { saved = false, keyless = false, highEffort = false } = {},
) {
  if (!(e instanceof ApiError)) return sentence(errorMessage(e))
  const text = SETTINGS_REFUSED[e.code]
  if (text) return text
  const failure = failureText(REASON_OF_CODE[e.code] ?? e.code, keyless, highEffort)
  if (failure) {
    const said = `${failure}${e.code === 'upstream' ? answered(e.message) : ''}`
    return saved && e.status === 502 ? `${said} Nothing was saved.` : said
  }
  if (e.status === 429) {
    return `Too many tries. Try again in ${e.retryAfter > 0 ? waitText(e.retryAfter) : 'a minute'}.`
  }
  return sentence(e.message)
}

/** One sentence for each reason a summary of a status report failed. */
const SUMMARY_FAILED: Record<string, string> = {
  auth: 'The endpoint refused the key.',
  quota: 'The endpoint says the account is out of credit.',
  upstream: 'The endpoint did not answer properly.',
  timeout: 'The endpoint did not answer in time.',
  model_unavailable: 'The endpoint does not know this model.',
  too_large: "The report is larger than the model's context.",
  request_refused: 'The endpoint refused the request.',
  endpoint_refused: "This router does not send to the endpoint's address.",
  unknown_host: "The endpoint's name does not resolve.",
  canceled: 'The request was cancelled.',
  refused: "The model's provider declined to answer.",
  truncated_reply: 'The model ran out of room before it finished.',
  bad_reply: "The model's answer could not be used.",
}

/** What a failed summary says, whatever the reason was. */
export function summaryFailure(reason: string) {
  return `The summary could not be made. ${SUMMARY_FAILED[reason] ?? 'The reason is not known.'}`
}

/** What a refused request for a summary says. A stale preview is not one: it carries the new text. */
export function summaryRefusal(e: ApiError) {
  switch (e.code) {
    case 'ai_off':
      return OFF_TEXT
    case 'not_set_up':
      return 'The AI assistant is not set up. An administrator can finish it under System › General.'
    case 'report_ai_off':
      return 'Status report summaries are turned off. An administrator can turn them on under System › General.'
    case 'summary_busy':
      return 'A summary of this report is already being made.'
  }
  if (e.status === 404) return 'That report is no longer kept.'
  if (e.status === 429) {
    return `Too many summaries, or the assistant is busy. Try again in ${e.retryAfter > 0 ? waitText(e.retryAfter) : 'a minute'}.`
  }
  return sentence(e.message)
}

const SLOTS = [
  ['source', 'alias'],
  ['source', 'portAlias'],
  ['destination', 'alias'],
  ['destination', 'portAlias'],
] as const

/**
 * The AI assistant's settings and model list as the router last said them,
 * and the question and proposal of the person asking. Nothing here reaches
 * the endpoint except ask, test, refreshModels and a save that leaves the
 * assistant on, each of which a person asks for. Memory only; sign-out calls
 * reset.
 */
export const useAiStore = defineStore('ai', () => {
  const settings = ref<AiSettingsReply | null>(null)
  const models = ref<AiModelsReply | null>(null)
  const question = ref('')
  const outcome = ref<Outcome | null>(null)
  const items = ref<ProposedItem[]>([])

  /** On, with an endpoint, a model and a reply format that worked. */
  const ready = computed(() => settings.value?.ready === true)
  /** Ready, with summaries of status reports switched on as well. */
  const reportReady = computed(() => settings.value?.reportReady === true)
  /** Ready, with sending firewall log lines switched on as well. */
  const logsReady = computed(() => settings.value?.logsReady === true)
  /** Ready, with AI log analysis switched on as well. */
  const logAnalysisReady = computed(() => settings.value?.logAnalysisReady === true)

  /** The settings read in flight, so pages that mount together share one. */
  let reading: Promise<AiSettingsReply> | null = null
  /** Moves when a write or a reset makes any read that began before it out of date. */
  let version = 0
  /** Moves only when the store is reset, which ends what a call in flight may leave behind. */
  let session = 0

  function supersede() {
    version++
    reading = null
  }

  /**
   * Reads the settings. Callers that ask while a read is in flight share it,
   * unless they follow a write or a change elsewhere and want what stands now:
   * `fresh` starts a read of its own. A read that a write or a reset has
   * overtaken says nothing.
   */
  async function loadSettings({ fresh = false } = {}) {
    if (fresh) supersede()
    const seen = version
    let read = reading
    if (!read) {
      const mine = Promise.resolve().then(() => api.ai.settings())
      const done = () => {
        if (reading === mine) reading = null
      }
      mine.then(done, done)
      reading = read = mine
    }
    const reply = await read
    if (seen === version) settings.value = reply
  }

  async function loadModels() {
    const was = session
    const list = await api.ai.models()
    if (was === session) models.value = list
  }

  /** A read that follows a write that worked must not turn that write into a failure. */
  async function alsoRead(read: () => Promise<void>) {
    try {
      await read()
    } catch {
      /* the write stands; the next load shows the rest */
    }
  }

  /** A call that found the settings moved leaves the card showing what is no longer so. */
  async function reread() {
    await Promise.all([alsoRead(() => loadSettings({ fresh: true })), alsoRead(loadModels)])
  }

  /**
   * A write another admin got in front of is refused, and the card reads what
   * stands now. One that returns after the store was reset leaves nothing.
   */
  async function written(write: () => Promise<AiSettingsReply>) {
    const was = session
    let reply: AiSettingsReply
    try {
      reply = await write()
    } catch (e) {
      if (was === session && e instanceof ApiError && e.code === 'settings_changed') {
        await reread()
      }
      throw e
    }
    if (was !== session) return reply
    supersede()
    settings.value = reply
    await alsoRead(loadModels)
    return reply
  }

  /**
   * Saves at once. The saved endpoint stands in for one that is not named, and
   * the stamp of the settings last read goes as basedOn, so a form built from
   * old settings is refused. A save that changes the endpoint or the key may
   * have dropped the list, so it is read again.
   */
  function save(change: Omit<AiSettingsRequest, 'endpoint' | 'basedOn'> & { endpoint?: string }) {
    const saved = settings.value
    return written(() =>
      api.ai.saveSettings({
        ...change,
        endpoint: change.endpoint ?? saved?.endpoint ?? '',
        basedOn: saved?.updated ?? '',
      }),
    )
  }

  /** The stamp of the settings the card shows, so a call is refused when they are not the saved ones. */
  const stamp = () => ({ basedOn: settings.value?.updated ?? '' })

  /**
   * A call that failed reads the settings again, since the words for a failure
   * depend on them (a key saved, an endpoint). One that says they moved reads
   * the list too.
   */
  async function afterFailure(e: unknown) {
    if (staleSettings(e)) await reread()
    else await alsoRead(() => loadSettings({ fresh: true }))
  }

  /**
   * Probes the saved settings the card shows. A format that worked is stored,
   * and any answer may follow a change elsewhere, so the settings are read
   * again.
   */
  async function test(): Promise<AiTestReply> {
    const was = session
    let r: AiTestReply
    try {
      r = await api.ai.test(stamp())
    } catch (e) {
      if (was === session) await afterFailure(e)
      throw e
    }
    if (was === session) await alsoRead(() => loadSettings({ fresh: true }))
    return r
  }

  async function refreshModels() {
    const was = session
    let list: AiModelsReply
    try {
      list = await api.ai.refreshModels(stamp())
    } catch (e) {
      if (was === session) await afterFailure(e)
      throw e
    }
    if (was !== session) return
    models.value = list
    await alsoRead(() => loadSettings({ fresh: true }))
  }

  /** Writes a backup's AI settings section at once. */
  function restore(source: Parameters<typeof api.ai.restore>[0]) {
    return written(() => api.ai.restore(source))
  }

  function preview(config: Config, signal?: AbortSignal) {
    return api.ai.preview({ question: question.value, config }, signal)
  }

  /** Binds each name a rule uses to the proposed alias that carries it, once, at the start. */
  function trackAliases() {
    const owner = new Map<string, number>()
    items.value.forEach((it, i) => {
      if (it.kind === 'alias' && !owner.has((it.value as Alias).name)) {
        owner.set((it.value as Alias).name, i)
      }
    })
    for (const it of items.value) {
      if (it.kind !== 'rule') continue
      const rule = it.value as Rule
      for (const [side, field] of SLOTS) {
        const at = owner.get(rule[side]?.[field] ?? '')
        if (at !== undefined) it.refs.push({ side, field, item: at })
      }
    }
  }

  function take(r: AiAskReply) {
    items.value = []
    switch (r.status) {
      case 'proposal':
        items.value = (r.items ?? []).map((it) => ({
          kind: it.kind as ItemKind,
          value: it.value as ProposedValue,
          placeAfter: it.placeAfter ?? '',
          flags: it.flags ?? [],
          invented: it.invented ?? [],
          added: false,
          refs: [],
        }))
        trackAliases()
        outcome.value = {
          status: 'proposal',
          model: r.model,
          explanation: r.explanation ?? '',
          warnings: r.warnings ?? [],
          truncated: r.truncated,
          usage: r.usage,
        }
        return
      case 'empty':
        outcome.value = {
          status: 'empty',
          explanation: r.explanation ?? '',
          model: r.model,
          truncated: r.truncated,
          usage: r.usage,
        }
        return
      case 'invalid':
        outcome.value = { status: 'invalid', issues: r.issues ?? [] }
        return
      default:
        outcome.value = {
          status: 'failed',
          text: FAILED[r.reason ?? ''] ?? 'The answer could not be used.',
        }
    }
  }

  /**
   * Sends the question. Resolves to a fresh preview when what would go out
   * changed since the one the person read, which sends nothing; otherwise to
   * null, with the outcome set. A request that was aborted leaves it as it was.
   */
  async function ask(
    config: Config,
    previewHash?: string,
    signal?: AbortSignal,
  ): Promise<AiPreviewReply | null> {
    try {
      take(
        await api.ai.ask(
          { question: question.value, config, ...(previewHash ? { previewHash } : {}) },
          signal,
        ),
      )
    } catch (e) {
      if (signal?.aborted) return null
      if (e instanceof ApiError && e.status === 409 && e.code === 'stale_preview') {
        return (e.body as AiStaleReply).preview
      }
      items.value = []
      outcome.value = {
        status: 'error',
        text: e instanceof ApiError ? refusal(e) : sentence(errorMessage(e)),
      }
    }
    return null
  }

  /** Back to the question, keeping what was typed. */
  function clearOutcome() {
    outcome.value = null
    items.value = []
  }

  /** Whether the draft holds the item now: the alias by its name, the others by the id they were saved with. */
  function isAdded(item: ProposedItem) {
    if (!item.added) return false
    const config = useConfigStore()
    switch (item.kind) {
      case 'alias':
        return config.aliases.some((a) => a.name === (item.value as Alias).name)
      case 'rule':
        return config.rules.some((r) => r.id === (item.value as Rule).id)
      case 'portForward':
        return (config.nat.portForwards ?? []).some((f) => f.id === (item.value as PortForward).id)
      default:
        return (config.nat.outbound.rules ?? []).some(
          (o) => o.id === (item.value as OutboundRule).id,
        )
    }
  }

  /** The rules still to be added follow an alias to its new name, by the slots that named it and no others. */
  function followRename(index: number, now: string) {
    for (const other of items.value) {
      if (other.kind !== 'rule' || isAdded(other)) continue
      const rule = other.value as Rule
      for (const ref of other.refs) {
        if (ref.item === index && rule[ref.side]) rule[ref.side][ref.field] = now
      }
    }
  }

  /** A name belongs to the alias that was last saved under it, not to one that left the draft. */
  function claimName(index: number, name: string) {
    items.value.forEach((other, i) => {
      if (i !== index && other.kind === 'alias' && (other.value as Alias).name === name) {
        other.added = false
      }
    })
  }

  /**
   * Notes that an item went into the draft as `saved`. An alias saved under
   * another name than the model gave it carries that name into the rules
   * that are still to be added. A rule whose editor pointed a slot at another
   * alias stops following the proposed one.
   */
  function markAdded(index: number, saved: ProposedValue) {
    const item = items.value[index]
    if (!item) return
    if (item.kind === 'alias') {
      const now = (saved as Alias).name
      claimName(index, now)
      if ((item.value as Alias).name !== now) followRename(index, now)
    } else if (item.kind === 'rule') {
      const rule = saved as Rule
      item.refs = item.refs.filter((ref) => {
        const owner = items.value[ref.item]
        return owner !== undefined && rule[ref.side]?.[ref.field] === (owner.value as Alias).name
      })
    }
    item.value = saved
    item.added = true
  }

  // An alias renamed on the Aliases page is still the one that was added.
  useConfigStore().$onAction(({ name, args, after }) => {
    if (name !== 'upsertAlias') return
    const [alias, previous = alias.name] = args
    if (previous === alias.name) return
    const moved = items.value.flatMap((it, i) =>
      it.kind === 'alias' && isAdded(it) && (it.value as Alias).name === previous ? [i] : [],
    )
    if (moved.length === 0) return
    after(() => {
      for (const i of moved) {
        const it = items.value[i]
        if (!it) continue
        claimName(i, alias.name)
        it.value = { ...(it.value as Alias), name: alias.name }
        followRename(i, alias.name)
      }
    })
  }, true)

  /**
   * The aliases a rule waits for: a proposed one until the draft holds it,
   * any other until the draft has one under that name.
   */
  function blockedBy(item: ProposedItem) {
    if (item.kind !== 'rule') return []
    const have = new Set(useConfigStore().aliases.map((a) => a.name))
    const rule = item.value as Rule
    const names = new Set<string>()
    for (const [side, field] of SLOTS) {
      const name = rule[side]?.[field]
      if (!name) continue
      const ref = item.refs.find((r) => r.side === side && r.field === field)
      const owner = ref ? items.value[ref.item] : undefined
      if (owner ? !isAdded(owner) : !have.has(name)) names.add(name)
    }
    return [...names]
  }

  /**
   * Where a rule goes when it is added now, and whether that is beside a rule
   * proposed for the same place. Those keep the order they were proposed in
   * whichever is reviewed first: one follows the nearest proposed rule before
   * it that is in the draft, or precedes the nearest after it.
   */
  function placing(index: number): { after: string; mate: 'above' | 'below' | null } {
    const item = items.value[index]
    if (!item || item.kind !== 'rule') return { after: '', mate: null }
    const rule = item.value as Rule
    const spot = (it: ProposedItem) => (it.placeAfter === 'bottom' ? '' : it.placeAfter)
    const mates = items.value
      .map((it, i) => ({ it, i }))
      .filter(
        ({ it }) =>
          it.kind === 'rule' && (it.value as Rule).zone === rule.zone && spot(it) === spot(item),
      )
    const before = mates.filter((m) => m.i < index && isAdded(m.it)).at(-1)
    if (before) return { after: (before.it.value as Rule).id, mate: 'above' }
    const after = mates.find((m) => m.i > index && isAdded(m.it))
    if (after) {
      const rules = useConfigStore().rules
      const at = rules.findIndex((r) => r.id === (after.it.value as Rule).id)
      return { after: at > 0 ? (rules[at - 1]?.id ?? 'top') : 'top', mate: 'below' }
    }
    return { after: item.placeAfter, mate: null }
  }

  function placementFor(index: number) {
    return placing(index).after
  }

  function reset() {
    session++
    supersede()
    settings.value = null
    models.value = null
    question.value = ''
    outcome.value = null
    items.value = []
  }

  return {
    settings,
    models,
    question,
    outcome,
    items,
    ready,
    reportReady,
    logsReady,
    logAnalysisReady,
    loadSettings,
    loadModels,
    save,
    test,
    refreshModels,
    restore,
    preview,
    ask,
    clearOutcome,
    isAdded,
    markAdded,
    blockedBy,
    placing,
    placementFor,
    reset,
  }
})
