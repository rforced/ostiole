import { flushPromises, mount, RouterLinkStub } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { nextTick } from 'vue'

import { ApiError, api } from '@/lib/api'
import {
  MOVE_LOCKOUT_WARN,
  RATE_LIMIT_NOTE,
  REVIEW_NOT_CHECKED,
  STALE_DRAFT_NOTE,
} from '@/lib/review'
import type { ReviewFinding, RulesReviewReply } from '@/lib/types.gen'
import { useAiStore } from '@/stores/ai'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { useConfirmStore } from '@/stores/confirm'
import { draftOf, emptyConfig, must, rule, sessionOf } from '@/test/fixtures'
import RulesReviewSection from '@/views/firewall/RulesReviewSection.vue'

const pushMock = vi.fn(() => Promise.resolve())
vi.mock('vue-router', () => ({
  useRouter: () => ({ push: pushMock }),
}))

function deferred<T>() {
  let resolve!: (value: T) => void
  let reject!: (reason?: unknown) => void
  const promise = new Promise<T>((res, rej) => {
    resolve = res
    reject = rej
  })
  return { promise, resolve, reject }
}

function replyOf(
  findings: ReviewFinding[],
  notJudged: Record<string, number> = {},
  pairBudgetExhausted = false,
): RulesReviewReply {
  return { findings, notJudged, pairBudgetExhausted }
}

function baseDraft() {
  return {
    ...emptyConfig(),
    zones: [{ name: 'lan' }, { name: 'wan', external: true }],
    rules: [
      rule({ id: 'r-accept', zone: 'lan', enabled: true, action: 'accept', protocol: 'any' }),
      rule({
        id: 'r-drop',
        zone: 'lan',
        enabled: true,
        action: 'drop',
        protocol: 'tcp',
        description: 'Block web',
      }),
      rule({ id: 'r-acc-sub', zone: 'lan', enabled: true, action: 'accept', protocol: 'tcp' }),
    ],
    nat: {
      outbound: { mode: 'automatic' as const },
      portForwards: [
        {
          id: 'pf-1',
          enabled: true,
          zone: 'wan',
          protocol: 'tcp' as const,
          ports: ['443'],
          target: '192.0.2.80',
        },
      ],
      oneToOne: [
        {
          id: 'oto-1',
          enabled: true,
          zone: 'wan',
          external: '203.0.113.10',
          internal: '192.0.2.90',
        },
      ],
    },
  }
}

function mountReview({
  role = 'admin',
  aiReady = false,
  reorder,
}: {
  role?: 'admin' | 'operator' | 'viewer'
  aiReady?: boolean
  reorder?: (fn: () => void) => void
} = {}) {
  setActivePinia(createPinia())
  const auth = useAuthStore()
  auth.user = sessionOf({ username: 'u', role })
  useAiStore().settings = {
    enabled: aiReady,
    ready: aiReady,
    model: aiReady ? 'acme/model-a' : '',
    host: aiReady ? 'api.example.com' : '',
  }
  const config = useConfigStore()
  const cfg = baseDraft()
  config.saved = cfg
  config.replaceDraft(cfg)
  const wrapper = mount(RulesReviewSection, {
    props: reorder ? { reorder } : {},
    global: {
      stubs: {
        RouterLink: RouterLinkStub,
        ExplainDialog: {
          name: 'ExplainDialog',
          props: ['open', 'kind', 'target'],
          template:
            '<div data-stub="explain-dialog" :data-open="String(open)" :data-kind="kind"><slot name="facts" /></div>',
        },
        RuleDialog: {
          name: 'RuleDialog',
          props: ['open', 'rule', 'zone'],
          template:
            '<div data-stub="rule-dialog" :data-open="String(open)" :data-id="rule?.id ?? \'\'" />',
        },
        PortForwardDialog: {
          name: 'PortForwardDialog',
          props: ['open', 'forward'],
          template:
            '<div data-stub="pf-dialog" :data-open="String(open)" :data-id="forward?.id ?? \'\'" />',
        },
        OneToOneDialog: {
          name: 'OneToOneDialog',
          props: ['open', 'entry'],
          template:
            '<div data-stub="one-dialog" :data-open="String(open)" :data-id="entry?.id ?? \'\'" />',
        },
      },
    },
  })
  return { wrapper, config, confirm: useConfirmStore() }
}

describe('RulesReviewSection', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    pushMock.mockClear()
  })

  afterEach(() => {
    vi.restoreAllMocks()
    vi.useRealTimers()
  })

  it('shows Reading… before the first read lands and No findings. when clean', async () => {
    const first = deferred<RulesReviewReply>()
    vi.spyOn(api, 'rulesReview').mockReturnValueOnce(first.promise)

    const { wrapper } = mountReview()
    expect(wrapper.text()).toContain('Rule Review')
    expect(wrapper.text()).toContain('Reading…')
    expect(wrapper.text()).not.toContain('No findings.')
    // Always open, never folded.
    expect(wrapper.find('[aria-expanded]').exists()).toBe(false)

    first.resolve(replyOf([], { disabled: 2 }))
    await flushPromises()
    expect(wrapper.text()).toContain('No findings.')
    expect(wrapper.get('[data-not-judged]').text()).toBe('2 rules not judged (2 disabled).')
    expect(wrapper.get('[data-review-not-checked]').text()).toBe(REVIEW_NOT_CHECKED)
    const unusedLink = wrapper
      .findAllComponents(RouterLinkStub)
      .find((l) => l.props('to') === '/system/configuration#unused')
    expect(unusedLink?.text()).toBe('System › Configuration › Unused')
  })

  it('draws move_above only when listed and shows lockout warn beside it', async () => {
    const overriddenDrop: ReviewFinding = {
      code: 'shadowed',
      reason: 'overridden',
      level: 'warning',
      items: [
        { kind: 'rule', id: 'r-drop', zone: 'lan' },
        { kind: 'rule', id: 'r-accept', zone: 'lan' },
      ],
      text: 'Rule r-drop is never reached because earlier rule r-accept in zone lan matches the same traffic with a different action.',
      actions: [
        { action: 'remove', kind: 'rule', id: 'r-drop' },
        { action: 'edit', kind: 'rule', id: 'r-drop' },
        {
          action: 'move_above',
          kind: 'rule',
          id: 'r-drop',
          above: 'r-accept',
          warn: 'may_lock_out',
        },
      ],
    }
    const overriddenAccept: ReviewFinding = {
      code: 'shadowed',
      reason: 'overridden',
      level: 'warning',
      items: [
        { kind: 'rule', id: 'r-acc-sub', zone: 'lan' },
        { kind: 'rule', id: 'r-drop', zone: 'lan' },
      ],
      text: 'Rule r-acc-sub is never reached.',
      actions: [
        { action: 'remove', kind: 'rule', id: 'r-acc-sub' },
        { action: 'edit', kind: 'rule', id: 'r-acc-sub' },
      ],
    }
    vi.spyOn(api, 'rulesReview').mockResolvedValueOnce(
      replyOf([overriddenDrop, overriddenAccept], {}, true),
    )

    const { wrapper } = mountReview()
    await flushPromises()

    const rows = wrapper.findAll('[data-review-finding]')
    expect(rows).toHaveLength(2)
    expect(rows[0]?.find('[data-action="move_above"]').text()).toBe('Move above r-accept')
    expect(rows[0]?.get('[data-lockout-warn]').text()).toBe(MOVE_LOCKOUT_WARN)
    expect(rows[1]?.find('[data-action="move_above"]').exists()).toBe(false)
    expect(rows[1]?.find('[data-lockout-warn]').exists()).toBe(false)
    expect(wrapper.get('[data-pair-budget]').text()).toContain('Too many rules')
  })

  it('hides actions and lockout warning for viewers while still showing findings', async () => {
    const finding: ReviewFinding = {
      code: 'shadowed',
      reason: 'overridden',
      level: 'warning',
      items: [
        { kind: 'rule', id: 'r-drop', zone: 'lan' },
        { kind: 'rule', id: 'r-accept', zone: 'lan' },
      ],
      text: 'Rule r-drop is never reached.',
      actions: [
        { action: 'remove', kind: 'rule', id: 'r-drop' },
        {
          action: 'move_above',
          kind: 'rule',
          id: 'r-drop',
          above: 'r-accept',
          warn: 'may_lock_out',
        },
      ],
    }
    vi.spyOn(api, 'rulesReview').mockResolvedValueOnce(replyOf([finding]))

    const { wrapper } = mountReview({ role: 'viewer' })
    await flushPromises()

    expect(wrapper.findAll('[data-review-finding]')).toHaveLength(1)
    expect(wrapper.findAll('[data-action]')).toHaveLength(0)
    expect(wrapper.find('[data-lockout-warn]').exists()).toBe(false)
  })

  it('re-posts on draft change, hides actions until the new reply lands, and ignores stale actions', async () => {
    const finding: ReviewFinding = {
      code: 'shadowed',
      reason: 'overridden',
      level: 'warning',
      items: [
        { kind: 'rule', id: 'r-drop', zone: 'lan' },
        { kind: 'rule', id: 'r-accept', zone: 'lan' },
      ],
      text: 'Rule r-drop is never reached.',
      actions: [
        { action: 'remove', kind: 'rule', id: 'r-drop' },
        { action: 'move_above', kind: 'rule', id: 'r-drop', above: 'r-accept' },
      ],
    }
    const second = deferred<RulesReviewReply>()
    const spy = vi
      .spyOn(api, 'rulesReview')
      .mockResolvedValueOnce(replyOf([finding]))
      .mockReturnValueOnce(second.promise)

    const { wrapper, config } = mountReview()
    await flushPromises()
    expect(spy).toHaveBeenCalledTimes(1)
    const moveBtn = wrapper.get('[data-action="move_above"]')

    // Mutate draft synchronously, then fire a click on the old button before Vue re-renders.
    must(draftOf(config).rules?.[0]).enabled = false
    await moveBtn.trigger('click')
    await nextTick()

    // Stale click did not reorder, hid actions while checking, triggered recheck, and marked the row.
    expect(config.rulesForZone('lan').map((r) => r.id)).toEqual(['r-accept', 'r-drop', 'r-acc-sub'])
    expect(wrapper.findAll('[data-action]')).toHaveLength(0)
    expect(wrapper.get('[data-stale-note]').text()).toBe(STALE_DRAFT_NOTE)
    expect(wrapper.get('[data-review-checking]').text()).toBe('Checking again.')
    // Neither the checking strip nor the stale note carries role="status" (reserved for ApplyBar).
    expect(wrapper.find('[role="status"]').exists()).toBe(false)
    expect(spy).toHaveBeenCalledTimes(2)

    second.resolve(replyOf([]))
    await flushPromises()
    expect(wrapper.text()).toContain('No findings.')
  })

  it('aborts a pending Remove if the draft changes while the confirm dialog is open', async () => {
    const finding: ReviewFinding = {
      code: 'shadowed',
      reason: 'repeats',
      level: 'note',
      items: [
        { kind: 'rule', id: 'r-drop', zone: 'lan' },
        { kind: 'rule', id: 'r-accept', zone: 'lan' },
      ],
      text: 'Rule r-drop repeats r-accept.',
      actions: [{ action: 'remove', kind: 'rule', id: 'r-drop' }],
    }
    const nextRead = deferred<RulesReviewReply>()
    vi.spyOn(api, 'rulesReview')
      .mockResolvedValueOnce(replyOf([finding]))
      .mockReturnValueOnce(nextRead.promise)

    const { wrapper, config, confirm } = mountReview()
    await flushPromises()

    const ask = deferred<boolean>()
    vi.spyOn(confirm, 'ask').mockReturnValueOnce(ask.promise)

    await wrapper.get('[data-action="remove"]').trigger('click')
    // Draft changes while the confirm dialog is waiting.
    must(draftOf(config).rules?.[0]).enabled = false
    ask.resolve(true)
    await flushPromises()

    expect(config.rules.some((r) => r.id === 'r-drop')).toBe(true)
    expect(wrapper.get('[data-stale-note]').text()).toBe(STALE_DRAFT_NOTE)
  })

  it('executes remove, move_above and edit actions on a fresh draft', async () => {
    const findings: ReviewFinding[] = [
      {
        code: 'shadowed',
        reason: 'overridden',
        level: 'warning',
        items: [
          { kind: 'rule', id: 'r-drop', zone: 'lan' },
          { kind: 'rule', id: 'r-accept', zone: 'lan' },
        ],
        text: 'Rule r-drop is shadowed.',
        actions: [
          { action: 'remove', kind: 'rule', id: 'r-drop' },
          { action: 'edit', kind: 'rule', id: 'r-drop' },
          { action: 'move_above', kind: 'rule', id: 'r-drop', above: 'r-accept' },
        ],
      },
      {
        code: 'wan_open',
        reason: 'port_forward',
        level: 'warning',
        items: [{ kind: 'portForward', id: 'pf-1', zone: 'wan' }],
        text: 'Port forward pf-1 opens WAN.',
        actions: [{ action: 'edit', kind: 'portForward', id: 'pf-1' }],
      },
      {
        code: 'wan_open',
        reason: 'one_to_one',
        level: 'warning',
        items: [{ kind: 'oneToOne', id: 'oto-1', zone: 'wan' }],
        text: '1:1 mapping oto-1 opens WAN.',
        actions: [{ action: 'edit', kind: 'oneToOne', id: 'oto-1' }],
      },
      {
        code: 'wan_open',
        reason: 'upnp',
        level: 'warning',
        items: [],
        text: 'UPnP is on.',
        actions: [{ action: 'edit', kind: 'upnp', id: '' }],
      },
    ]
    vi.spyOn(api, 'rulesReview').mockResolvedValue(replyOf(findings))
    const reordered = vi.fn((fn: () => void) => fn())
    const { wrapper, config, confirm } = mountReview({ reorder: reordered })
    await flushPromises()

    const rows = wrapper.findAll('[data-review-finding]')
    // Edit actions open the matching dialog or route to UPnP.
    await must(rows[0]).get('[data-action="edit"]').trigger('click')
    expect(wrapper.get('[data-stub="rule-dialog"]').attributes('data-open')).toBe('true')
    expect(wrapper.get('[data-stub="rule-dialog"]').attributes('data-id')).toBe('r-drop')

    await must(rows[1]).get('[data-action="edit"]').trigger('click')
    expect(wrapper.get('[data-stub="pf-dialog"]').attributes('data-open')).toBe('true')
    expect(wrapper.get('[data-stub="pf-dialog"]').attributes('data-id')).toBe('pf-1')

    await must(rows[2]).get('[data-action="edit"]').trigger('click')
    expect(wrapper.get('[data-stub="one-dialog"]').attributes('data-open')).toBe('true')
    expect(wrapper.get('[data-stub="one-dialog"]').attributes('data-id')).toBe('oto-1')

    await must(rows[3]).get('[data-action="edit"]').trigger('click')
    expect(pushMock).toHaveBeenCalledWith('/services/upnp')

    // Move above reorders B before A through reorder().
    await must(rows[0]).get('[data-action="move_above"]').trigger('click')
    expect(reordered).toHaveBeenCalledTimes(1)
    expect(config.rulesForZone('lan').map((r) => r.id)).toEqual(['r-drop', 'r-accept', 'r-acc-sub'])

    // Wait for debounced re-read so actions become ready again, then test Remove.
    vi.advanceTimersByTime(400)
    await flushPromises()
    vi.spyOn(confirm, 'ask').mockResolvedValueOnce(true)
    await must(wrapper.findAll('[data-review-finding]')[0])
      .get('[data-action="remove"]')
      .trigger('click')
    await flushPromises()
    expect(config.rules.some((r) => r.id === 'r-drop')).toBe(false)
  })

  it('shows an error line when the draft fails validation', async () => {
    vi.spyOn(api, 'rulesReview').mockRejectedValueOnce(new ApiError(422, 'invalid'))
    const { wrapper } = mountReview()
    await flushPromises()
    expect(wrapper.get('[role="alert"]').text()).toBe(
      'The draft does not pass the router checks yet, so its rules cannot be reviewed.',
    )
  })

  it('keeps the last report with actions hidden on 429 and shows the retry note without role="status"', async () => {
    const finding: ReviewFinding = {
      code: 'wide',
      reason: 'wide',
      level: 'note',
      items: [{ kind: 'rule', id: 'r-accept', zone: 'lan' }],
      text: 'Rule r-accept is wide.',
      actions: [{ action: 'edit', kind: 'rule', id: 'r-accept' }],
    }
    const rateLimited = new ApiError(429, 'too many requests')
    rateLimited.retryAfter = 5
    vi.spyOn(api, 'rulesReview')
      .mockResolvedValueOnce(replyOf([finding]))
      .mockRejectedValueOnce(rateLimited)
      .mockResolvedValueOnce(replyOf([finding]))

    const { wrapper, config } = mountReview()
    await flushPromises()
    expect(wrapper.findAll('[data-action]')).toHaveLength(1)

    must(draftOf(config).rules?.[0]).enabled = false
    vi.advanceTimersByTime(400)
    await flushPromises()

    expect(wrapper.findAll('[data-review-finding]')).toHaveLength(1)
    expect(wrapper.findAll('[data-action]')).toHaveLength(0)
    expect(wrapper.get('[data-review-retrying]').text()).toBe(RATE_LIMIT_NOTE)
    expect(wrapper.find('[role="status"]').exists()).toBe(false)

    vi.advanceTimersByTime(5000)
    await flushPromises()
    expect(wrapper.find('[data-review-retrying]').exists()).toBe(false)
    expect(wrapper.findAll('[data-action]')).toHaveLength(1)
  })

  it('shows Explain all only when the assistant is ready with findings and passes checked counts', async () => {
    const findings: ReviewFinding[] = [
      {
        code: 'shadowed',
        reason: 'overridden',
        level: 'warning',
        items: [
          { kind: 'rule', id: 'r-drop', zone: 'lan' },
          { kind: 'rule', id: 'r-accept', zone: 'lan' },
        ],
        text: 'Rule r-drop is shadowed.',
        actions: [{ action: 'remove', kind: 'rule', id: 'r-drop' }],
      },
      {
        code: 'wide',
        reason: 'wide',
        level: 'note',
        items: [{ kind: 'rule', id: 'r-accept', zone: 'lan' }],
        text: 'Rule r-accept is wide.',
        actions: [{ action: 'edit', kind: 'rule', id: 'r-accept' }],
      },
    ]

    // Hidden when the assistant is not ready.
    vi.spyOn(api, 'rulesReview').mockResolvedValueOnce(replyOf(findings))
    const off = mountReview({ aiReady: false })
    await flushPromises()
    expect(off.wrapper.find('[data-explain-review]').exists()).toBe(false)

    // Hidden for viewers even when the assistant is ready.
    vi.spyOn(api, 'rulesReview').mockResolvedValueOnce(replyOf(findings))
    const viewer = mountReview({ role: 'viewer', aiReady: true })
    await flushPromises()
    expect(viewer.wrapper.find('[data-explain-review]').exists()).toBe(false)

    // Hidden when there are no findings.
    vi.spyOn(api, 'rulesReview').mockResolvedValueOnce(replyOf([]))
    const empty = mountReview({ aiReady: true })
    await flushPromises()
    expect(empty.wrapper.find('[data-explain-review]').exists()).toBe(false)

    // Shown when ready with findings; opens ExplainDialog for review with counts by level.
    vi.spyOn(api, 'rulesReview').mockResolvedValueOnce(replyOf(findings, { disabled: 1 }))
    const ready = mountReview({ role: 'operator', aiReady: true })
    await flushPromises()
    const btn = ready.wrapper.get('[data-explain-review]')
    expect(btn.text()).toBe('Explain all')
    expect(ready.wrapper.find('[data-stub="explain-dialog"]').exists()).toBe(false)

    await btn.trigger('click')
    const dialog = ready.wrapper.get('[data-stub="explain-dialog"]')
    expect(dialog.attributes('data-open')).toBe('true')
    expect(dialog.attributes('data-kind')).toBe('review')
    expect(dialog.get('[data-review-checked]').text()).toBe('1 warning, 1 note.')
    expect(dialog.text()).toContain('1 rule not judged (1 disabled).')
  })
})
