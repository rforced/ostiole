import { defineStore } from 'pinia'
import { computed, ref, watch } from 'vue'

import { ApiError, api } from '@/lib/api'
import { errorMessage } from '@/lib/async'
import type {
  AiExplainPoint,
  AiExplainReply,
  AiPreviewReply,
  AiStaleReply,
  AiUsage,
  Config,
} from '@/lib/types.gen'
import { refusal, useAiStore } from '@/stores/ai'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'

/** What an explanation is about: one rule, one alias, the system rules, the draft as a whole, or its rule review. */
export type ExplainKind = 'rule' | 'alias' | 'system' | 'draft' | 'review'

/** How one explanation ended, as the panel shows it. `facts` are the router's own notes, never the model's. */
export type ExplainOutcome =
  | {
      status: 'explained'
      model: string
      summary: string
      points: AiExplainPoint[]
      caveats: string[]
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

function refused(e: ApiError, kind: ExplainKind) {
  if (e.status === 404 && e.code === 'no_such_item') {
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
  return refusal(e)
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

const keyOf = (kind: ExplainKind, target: string) => `${kind}:${target}`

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
  const results = ref<Record<string, ExplainOutcome>>({})
  const previews = ref<Record<string, AiPreviewReply>>({})
  /** Moves whenever everything is dropped, so a panel can end what it was waiting for. */
  const generation = ref(0)
  /** Moves with `generation`, and also when what is saved changes, which only the draft's explanation depends on. */
  const draftGeneration = ref(0)
  const genOf = (kind: ExplainKind) => (kind === 'draft' ? draftGeneration.value : generation.value)
  /** Calls in flight, which belong to the draft as it was when they went out. */
  let calls = 0
  /** The draft that what is held belongs to; set when the first thing is held. */
  let baseline = ''

  const holding = () =>
    calls > 0 || Object.keys(results.value).length > 0 || Object.keys(previews.value).length > 0

  function reset() {
    results.value = {}
    previews.value = {}
    baseline = ''
    generation.value++
    draftGeneration.value++
  }

  // The draft is compared in full only while something is held, and only when it changes.
  watch(
    () => config.edits,
    () => {
      if (holding() && fingerprint(config.draft) !== baseline) reset()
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
      delete results.value[keyOf('draft', '')]
      delete previews.value[keyOf('draft', '')]
      draftGeneration.value++
    },
  )

  function outcome(kind: ExplainKind, target = ''): ExplainOutcome | null {
    return results.value[keyOf(kind, target)] ?? null
  }

  function previewOf(kind: ExplainKind, target = ''): AiPreviewReply | null {
    return previews.value[keyOf(kind, target)] ?? null
  }

  function forget(kind: ExplainKind, target = '') {
    delete results.value[keyOf(kind, target)]
  }

  function hidePreview(kind: ExplainKind, target = '') {
    delete previews.value[keyOf(kind, target)]
  }

  function request(kind: ExplainKind, target: string, draft: Config, previewHash?: string) {
    return {
      kind,
      config: draft,
      ...(target ? { target } : {}),
      ...(previewHash ? { previewHash } : {}),
    }
  }

  /** Asks what would be sent and keeps it for the panel. Sends nothing. A failure is thrown as one sentence. */
  async function preview(kind: ExplainKind, target = '', signal?: AbortSignal) {
    const draft = config.draft
    if (!draft) throw new Error('No draft to explain.')
    if (!baseline || !holding()) baseline = fingerprint(draft)
    const gen = genOf(kind)
    calls++
    try {
      const reply = await api.ai.explainPreview(request(kind, target, draft), signal)
      if (!signal?.aborted && gen === genOf(kind)) {
        previews.value[keyOf(kind, target)] = reply
      }
    } catch (e) {
      if (signal?.aborted || gen !== genOf(kind)) return
      throw new Error(e instanceof ApiError ? refused(e, kind) : sentence(errorMessage(e)), {
        cause: e,
      })
    } finally {
      calls--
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
  ): Promise<AiPreviewReply | null> {
    const draft = config.draft
    if (!draft) return null
    if (!baseline || !holding()) baseline = fingerprint(draft)
    const gen = genOf(kind)
    const key = keyOf(kind, target)
    const keep = (o: ExplainOutcome) => {
      if (gen === genOf(kind)) results.value[key] = o
    }
    calls++
    try {
      keep(take(await api.ai.explain(request(kind, target, draft, previewHash), signal)))
    } catch (e) {
      if (signal?.aborted || gen !== genOf(kind)) return null
      const fresh = e instanceof ApiError && e.status === 409 && e.code === 'stale_preview'
      const newer = fresh ? (e.body as AiStaleReply | null)?.preview : undefined
      if (newer) {
        previews.value[key] = newer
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
      calls--
    }
    return null
  }

  return {
    generation,
    draftGeneration,
    outcome,
    previewOf,
    forget,
    hidePreview,
    preview,
    explain,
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
