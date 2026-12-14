import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import type { Ref } from 'vue'
import { defineComponent, nextTick, ref } from 'vue'

import { ApiError, api } from '@/lib/api'
import { useDraftRisks } from '@/lib/draftRisks'
import type { Risk } from '@/lib/types.gen'
import { useConfigStore } from '@/stores/config'
import { draftOf, emptyConfig, must, rule } from '@/test/fixtures'

function tooManyRequests(retryAfter = 0, code = ''): ApiError {
  const err = new ApiError(429, 'too many requests', [], code)
  err.retryAfter = retryAfter
  return err
}

const sampleRisk: Risk = {
  kind: 'rule',
  id: 'wan-web',
  zone: 'wan',
  codes: ['opens_wan'],
  text: 'Rule wan-web lets traffic in from the external zone wan.',
}

let mountedResult!: ReturnType<typeof useDraftRisks>
const Harness = defineComponent({
  props: {
    active: { type: Object as () => Ref<boolean>, required: true },
  },
  setup(props) {
    mountedResult = useDraftRisks(props.active)
    return () => null
  },
})

async function mountDraftRisks(initialActive = true) {
  setActivePinia(createPinia())
  const config = useConfigStore()
  const cfg = {
    ...emptyConfig(),
    zones: [{ name: 'wan', external: true }],
    rules: [rule({ id: 'wan-web', zone: 'wan', enabled: true })],
  }
  config.saved = cfg
  config.replaceDraft(cfg)
  await nextTick()

  const active = ref(initialActive)
  const wrapper = mount(Harness, { props: { active } })
  return { wrapper, config, active, result: mountedResult }
}

describe('useDraftRisks 429 handling', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    vi.spyOn(api.config, 'diff').mockResolvedValue([])
  })

  afterEach(() => {
    vi.restoreAllMocks()
    vi.useRealTimers()
  })

  it('keeps the last risks as reading on 429 and retries after Retry-After', async () => {
    const spy = vi
      .spyOn(api.config, 'risks')
      .mockResolvedValueOnce({ risks: [sampleRisk] })
      .mockRejectedValueOnce(tooManyRequests(3, 'risks_busy'))
      .mockResolvedValueOnce({ risks: [] })

    const { wrapper, config, result } = await mountDraftRisks()
    await flushPromises()
    expect(result.risks.value).toEqual([sampleRisk])
    expect(result.state.value).toBe('ready')
    expect(result.error.value).toBe('')

    // Edit draft -> debounce fires -> 429 with Retry-After: 3.
    must(draftOf(config).rules?.[0]).enabled = false
    await nextTick()
    vi.advanceTimersByTime(400)
    await flushPromises()
    expect(spy).toHaveBeenCalledTimes(2)
    expect(result.risks.value).toEqual([sampleRisk])
    expect(result.state.value).toBe('reading')
    expect(result.error.value).toBe('')

    // Does not retry before 3 seconds.
    vi.advanceTimersByTime(2999)
    await flushPromises()
    expect(spy).toHaveBeenCalledTimes(2)

    // Retries at 3 seconds and marks ready with the new risks.
    vi.advanceTimersByTime(1)
    await flushPromises()
    expect(spy).toHaveBeenCalledTimes(3)
    expect(result.risks.value).toEqual([])
    expect(result.state.value).toBe('ready')

    wrapper.unmount()
  })

  it('falls back to 10 s without Retry-After and cancels retry on a newer draft edit', async () => {
    const spy = vi
      .spyOn(api.config, 'risks')
      .mockResolvedValueOnce({ risks: [sampleRisk] })
      .mockRejectedValueOnce(tooManyRequests(0))
      .mockResolvedValueOnce({ risks: [sampleRisk] })
      .mockRejectedValueOnce(tooManyRequests(10))
      .mockResolvedValueOnce({ risks: [] })

    const { wrapper, config, result } = await mountDraftRisks()
    await flushPromises()

    // 429 without Retry-After falls back to 10 s.
    must(draftOf(config).rules?.[0]).enabled = false
    await nextTick()
    vi.advanceTimersByTime(400)
    await flushPromises()
    expect(spy).toHaveBeenCalledTimes(2)
    expect(result.state.value).toBe('reading')
    expect(result.risks.value).toEqual([sampleRisk])

    vi.advanceTimersByTime(9999)
    await flushPromises()
    expect(spy).toHaveBeenCalledTimes(2)

    vi.advanceTimersByTime(1)
    await flushPromises()
    expect(spy).toHaveBeenCalledTimes(3)
    expect(result.state.value).toBe('ready')

    // A newer draft edit cancels a pending 429 retry timer.
    must(draftOf(config).rules?.[0]).enabled = true
    await nextTick()
    vi.advanceTimersByTime(400)
    await flushPromises()
    expect(spy).toHaveBeenCalledTimes(4)
    expect(result.state.value).toBe('reading')

    vi.advanceTimersByTime(2000)
    must(draftOf(config).rules?.[0]).enabled = false
    await nextTick()
    vi.advanceTimersByTime(400)
    await flushPromises()
    expect(spy).toHaveBeenCalledTimes(5)
    expect(result.state.value).toBe('ready')
    expect(result.risks.value).toEqual([])

    // Advancing past the original 10 s mark triggers no extra retry.
    vi.advanceTimersByTime(10000)
    await flushPromises()
    expect(spy).toHaveBeenCalledTimes(5)

    wrapper.unmount()
  })

  it('cancels a pending 429 retry when deactivated', async () => {
    const spy = vi
      .spyOn(api.config, 'risks')
      .mockRejectedValueOnce(tooManyRequests(5))
      .mockResolvedValueOnce({ risks: [] })

    const { wrapper, active, result } = await mountDraftRisks()
    await flushPromises()
    expect(spy).toHaveBeenCalledTimes(1)
    expect(result.state.value).toBe('reading')

    active.value = false
    await flushPromises()
    expect(result.state.value).toBe('idle')
    expect(result.risks.value).toEqual([])

    vi.advanceTimersByTime(10000)
    await flushPromises()
    expect(spy).toHaveBeenCalledTimes(1)

    wrapper.unmount()
  })
})
