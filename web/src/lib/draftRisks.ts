import type { Ref } from 'vue'
import { onBeforeUnmount, ref, watch } from 'vue'

import { ApiError, api } from '@/lib/api'
import { errorMessage } from '@/lib/async'
import type { Risk } from '@/lib/types.gen'
import { useConfigStore } from '@/stores/config'

/** How long after the last edit the risks are read again; the first read goes out at once. */
const READ_AFTER_MS = 400
/** Wait before retrying after 429 when Retry-After is absent. */
const RETRY_FALLBACK_S = 10

export type RisksState = 'idle' | 'reading' | 'ready' | 'failed'

/**
 * The router's own checks of the draft, read while `active` and again after
 * every edit. A reply for an older draft is dropped, and so is the request.
 * The last answer stays on screen while the next is read, so an edit does not
 * make the list blink. Nothing is read, or kept, while the draft is not on
 * offer for Apply.
 */
export function useDraftRisks(active: Ref<boolean>) {
  const config = useConfigStore()
  const risks = ref<Risk[]>([])
  const state = ref<RisksState>('idle')
  const error = ref('')
  let timer = 0
  let call: AbortController | null = null
  /** Moves with every draft and every stop, so only the newest read may answer. */
  let latest = 0

  function stop() {
    window.clearTimeout(timer)
    timer = 0
    call?.abort()
    call = null
    latest++
  }

  async function read(mine: number) {
    const draft = config.draft
    if (!draft) return
    const own = new AbortController()
    call = own
    try {
      const reply = await api.config.risks(draft, own.signal)
      if (mine !== latest) return
      risks.value = reply.risks ?? []
      error.value = ''
      state.value = 'ready'
    } catch (e) {
      if (mine !== latest || own.signal.aborted) return
      if (e instanceof ApiError && e.status === 429) {
        error.value = ''
        state.value = 'reading'
        const waitSec = e.retryAfter > 0 ? e.retryAfter : RETRY_FALLBACK_S
        timer = window.setTimeout(() => {
          timer = 0
          void read(mine)
        }, waitSec * 1000)
        return
      }
      risks.value = []
      error.value =
        e instanceof ApiError && e.status === 422
          ? 'The draft does not pass the router checks yet, so its risks cannot be listed.'
          : `The risks could not be read. ${errorMessage(e)}`
      state.value = 'failed'
    } finally {
      if (call === own) call = null
    }
  }

  watch(
    [active, () => config.edits],
    ([on]) => {
      stop()
      if (!on || !config.draft) {
        risks.value = []
        error.value = ''
        state.value = 'idle'
        return
      }
      const first = state.value === 'idle'
      state.value = 'reading'
      const mine = latest
      if (first) void read(mine)
      else timer = window.setTimeout(() => void read(mine), READ_AFTER_MS)
    },
    { immediate: true },
  )
  onBeforeUnmount(stop)

  return { risks, state, error }
}
