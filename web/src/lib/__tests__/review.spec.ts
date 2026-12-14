import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent } from 'vue'

import { ApiError, api } from '@/lib/api'
import {
  findingKey,
  itemLabel,
  itemLink,
  moveRuleAbove,
  notJudgedSummary,
  useRulesReview,
} from '@/lib/review'
import type { ReviewFinding, RulesReviewReply } from '@/lib/types.gen'
import { useConfigStore } from '@/stores/config'
import { draftOf, emptyConfig, must, rule } from '@/test/fixtures'

describe('review helpers', () => {
  it('builds a stable finding key from code, reason and items', () => {
    const f: ReviewFinding = {
      code: 'shadowed',
      reason: 'overridden',
      level: 'warning',
      items: [
        { kind: 'rule', id: 'b', zone: 'lan' },
        { kind: 'rule', id: 'a', zone: 'lan' },
      ],
      text: 'Rule b is never reached.',
      actions: [],
    }
    expect(findingKey(f)).toBe('shadowed:overridden:rule:b,rule:a')
  })

  it('summarises notJudged counts in a fixed order and stays empty for zero', () => {
    expect(notJudgedSummary(null)).toBe('')
    expect(notJudgedSummary({})).toBe('')
    expect(notJudgedSummary({ disabled: 0 })).toBe('')
    expect(notJudgedSummary({ disabled: 1 })).toBe('1 rule not judged (1 disabled).')
    expect(
      notJudgedSummary({ gateway: 2, disabled: 1, peer: 1, unreadable_ports: 2, custom: 3 }),
    ).toBe(
      '9 rules not judged (1 disabled, 1 names a WireGuard peer, 2 uses a gateway, 2 has ports that could not be read, 3 custom).',
    )
  })

  it('formats labels and routes for every item kind', () => {
    expect(itemLink({ kind: 'rule', id: 'r1', zone: 'wan' })).toBe('/firewall/rules#wan')
    expect(itemLabel({ kind: 'rule', id: 'r1', zone: 'wan' })).toBe('Rule r1')
    expect(itemLink({ kind: 'portForward', id: 'pf1', zone: 'wan' })).toBe('/firewall/nat')
    expect(itemLabel({ kind: 'portForward', id: 'pf1', zone: 'wan' })).toBe('Port forward pf1')
    expect(itemLink({ kind: 'oneToOne', id: 'o1', zone: 'wan' })).toBe('/firewall/nat')
    expect(itemLabel({ kind: 'oneToOne', id: 'o1', zone: 'wan' })).toBe('1:1 NAT o1')
    expect(itemLink({ kind: 'upnp', id: '', zone: '' })).toBe('/services/upnp')
    expect(itemLabel({ kind: 'upnp', id: '', zone: '' })).toBe('UPnP')
  })

  it('moves rule B immediately above rule A inside its zone while keeping other zones intact', () => {
    setActivePinia(createPinia())
    const config = useConfigStore()
    const cfg = {
      ...emptyConfig(),
      zones: [{ name: 'lan' }, { name: 'wan', external: true }],
      rules: [
        rule({ id: 'r0', zone: 'lan', enabled: true }),
        rule({ id: 'a', zone: 'lan', enabled: true }),
        rule({ id: 'w1', zone: 'wan', enabled: true }),
        rule({ id: 'r2', zone: 'lan', enabled: true }),
        rule({ id: 'b', zone: 'lan', enabled: true }),
      ],
    }
    config.saved = cfg
    config.replaceDraft(cfg)

    expect(moveRuleAbove(config, 'b', 'a')).toBe(true)
    expect(config.rulesForZone('lan').map((r) => r.id)).toEqual(['r0', 'b', 'a', 'r2'])
    expect(config.rulesForZone('wan').map((r) => r.id)).toEqual(['w1'])
    // Already above: no-op.
    expect(moveRuleAbove(config, 'b', 'a')).toBe(false)
    expect(moveRuleAbove(config, 'missing', 'a')).toBe(false)
  })
})

function tooManyRequests(retryAfter = 0): ApiError {
  const err = new ApiError(429, 'too many requests')
  err.retryAfter = retryAfter
  return err
}

function mountUseReview() {
  setActivePinia(createPinia())
  const config = useConfigStore()
  const cfg = {
    ...emptyConfig(),
    zones: [{ name: 'lan' }],
    rules: [rule({ id: 'r1', zone: 'lan', enabled: true })],
  }
  config.saved = cfg
  config.replaceDraft(cfg)

  let apiResult!: ReturnType<typeof useRulesReview>
  const Harness = defineComponent({
    setup() {
      apiResult = useRulesReview()
      return () => null
    },
  })
  const wrapper = mount(Harness)
  return { wrapper, config, review: apiResult }
}

describe('useRulesReview 429 handling', () => {
  beforeEach(() => {
    vi.useFakeTimers()
  })

  afterEach(() => {
    vi.restoreAllMocks()
    vi.useRealTimers()
  })

  it('keeps the last report with actions hidden on 429 and retries after Retry-After', async () => {
    const firstReply: RulesReviewReply = {
      findings: [
        {
          code: 'wide',
          reason: 'wide',
          level: 'note',
          items: [{ kind: 'rule', id: 'r1', zone: 'lan' }],
          text: 'Rule r1 is wide.',
          actions: [{ action: 'edit', kind: 'rule', id: 'r1' }],
        },
      ],
      notJudged: {},
      pairBudgetExhausted: false,
    }
    const cleanReply: RulesReviewReply = {
      findings: [],
      notJudged: {},
      pairBudgetExhausted: false,
    }
    const spy = vi
      .spyOn(api, 'rulesReview')
      .mockResolvedValueOnce(firstReply)
      .mockRejectedValueOnce(tooManyRequests(3))
      .mockResolvedValueOnce(cleanReply)

    const { wrapper, config, review } = mountUseReview()
    await flushPromises()
    expect(review.report.value).toEqual(firstReply)
    expect(review.actionsReady.value).toBe(true)
    expect(review.retrying.value).toBe(false)

    // Edit draft -> debounce fires -> 429 with Retry-After: 3.
    must(draftOf(config).rules?.[0]).enabled = false
    vi.advanceTimersByTime(400)
    await flushPromises()
    expect(spy).toHaveBeenCalledTimes(2)
    expect(review.report.value).toEqual(firstReply)
    expect(review.actionsReady.value).toBe(false)
    expect(review.retrying.value).toBe(true)
    expect(review.state.value).toBe('reading')

    // Does not retry before 3 seconds.
    vi.advanceTimersByTime(2999)
    await flushPromises()
    expect(spy).toHaveBeenCalledTimes(2)

    // Retries at 3 seconds and restores actionsReady.
    vi.advanceTimersByTime(1)
    await flushPromises()
    expect(spy).toHaveBeenCalledTimes(3)
    expect(review.report.value).toEqual(cleanReply)
    expect(review.actionsReady.value).toBe(true)
    expect(review.retrying.value).toBe(false)

    wrapper.unmount()
  })

  it('falls back to 10 s when Retry-After is absent and cancels retry on a newer draft edit', async () => {
    const cleanReply: RulesReviewReply = {
      findings: [],
      notJudged: {},
      pairBudgetExhausted: false,
    }
    const spy = vi
      .spyOn(api, 'rulesReview')
      .mockResolvedValueOnce(cleanReply)
      .mockRejectedValueOnce(tooManyRequests(0))
      .mockResolvedValueOnce(cleanReply)
      .mockRejectedValueOnce(tooManyRequests(10))
      .mockResolvedValueOnce(cleanReply)

    const { wrapper, config, review } = mountUseReview()
    await flushPromises()

    // 429 without Retry-After falls back to 10 s.
    must(draftOf(config).rules?.[0]).enabled = false
    vi.advanceTimersByTime(400)
    await flushPromises()
    expect(spy).toHaveBeenCalledTimes(2)
    expect(review.retrying.value).toBe(true)

    vi.advanceTimersByTime(9999)
    await flushPromises()
    expect(spy).toHaveBeenCalledTimes(2)

    vi.advanceTimersByTime(1)
    await flushPromises()
    expect(spy).toHaveBeenCalledTimes(3)
    expect(review.retrying.value).toBe(false)
    expect(review.actionsReady.value).toBe(true)

    // A newer draft change cancels a pending 429 retry timer.
    must(draftOf(config).rules?.[0]).enabled = true
    vi.advanceTimersByTime(400)
    await flushPromises()
    expect(spy).toHaveBeenCalledTimes(4)
    expect(review.retrying.value).toBe(true)

    // Edit again before the 10 s retry fires.
    vi.advanceTimersByTime(2000)
    must(draftOf(config).rules?.[0]).enabled = false
    expect(review.retrying.value).toBe(false)

    vi.advanceTimersByTime(400)
    await flushPromises()
    expect(spy).toHaveBeenCalledTimes(5)
    expect(review.actionsReady.value).toBe(true)

    // Advancing past the original 10 s mark triggers no extra retry.
    vi.advanceTimersByTime(10000)
    await flushPromises()
    expect(spy).toHaveBeenCalledTimes(5)

    wrapper.unmount()
  })
})
