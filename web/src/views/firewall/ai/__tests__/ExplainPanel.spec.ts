import { flushPromises, mount, RouterLinkStub } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { nextTick } from 'vue'

import { ApiError, api } from '@/lib/api'
import type { AiExplainReply, AiPreviewReply, AiSettingsReply, Config } from '@/lib/types.gen'
import { useAiStore } from '@/stores/ai'
import {
  RISKS_RETRY_MAX_MS,
  RISKS_RETRY_MS,
  useAiExplainStore,
  type ExplainKind,
} from '@/stores/aiExplain'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { emptyConfig, must, rule, sessionOf } from '@/test/fixtures'
import ExplainPanel from '@/views/firewall/ai/ExplainPanel.vue'

const settings = (over: Partial<AiSettingsReply> = {}): AiSettingsReply => ({
  enabled: true,
  ready: true,
  model: 'acme/model-a',
  host: 'api.example.com',
  ...over,
})

const explained = (over: Partial<AiExplainReply> = {}): AiExplainReply => ({
  status: 'explained',
  model: 'acme/model-a',
  truncated: false,
  cut: false,
  summary: 'Lets lan reach the web.',
  points: [],
  caveats: [],
  suggestions: [],
  facts: [],
  checks: [],
  usage: { in: 1200, out: 80 },
  ...over,
})

/** A reply as the router writes it, with the notes of its own beside the model's. */
const withFacts = (reply: AiExplainReply, facts: string[]): AiExplainReply => ({
  ...reply,
  facts,
})

const preview = (over: Partial<AiPreviewReply> = {}): AiPreviewReply => ({
  text: 'System:\nrules\n\nUser:\n{"rules":[{"id":"r1"}]}\n\nSubject:\n{"rule":{"id":"r1"}}',
  hash: 'h1',
  truncated: false,
  ...over,
})

/** The preview as a viewer, or anyone with the assistant off, gets it: Ostiole's notes and no text. */
const notesOnly = (facts: string[] = []): AiPreviewReply => ({
  text: '',
  hash: '',
  truncated: false,
  facts,
})

function mountPanel(
  kind: ExplainKind = 'rule',
  target = 'r1',
  ready = true,
  { fact = true, role = 'operator' } = {},
) {
  setActivePinia(createPinia())
  const config = useConfigStore()
  const cfg = {
    ...emptyConfig(),
    zones: [{ name: 'lan' }, { name: 'wan', external: true }],
    rules: [rule({ id: 'r1', zone: 'lan' }), rule({ id: 'r2', zone: 'wan' })],
    aliases: [{ name: 'servers', type: 'hosts' as const, entries: ['192.0.2.10'] }],
  }
  config.saved = cfg
  config.replaceDraft(cfg)
  useAuthStore().user = sessionOf({ username: 'op', role })
  useAiStore().settings = settings({ ready, enabled: ready })
  const wrapper = mount(ExplainPanel, {
    props: { kind, target },
    slots: fact ? { facts: '<p data-fact>accept tcp from any to any in lan</p>' } : {},
    global: { stubs: { RouterLink: RouterLinkStub } },
  })
  return { wrapper, config, ai: useAiStore(), store: useAiExplainStore() }
}

const button = (wrapper: ReturnType<typeof mount>, label: string) =>
  must(wrapper.findAll('button').find((b) => b.text() === label))
const hasButton = (wrapper: ReturnType<typeof mount>, label: string) =>
  wrapper.findAll('button').some((b) => b.text() === label)
const box = (wrapper: ReturnType<typeof mount>) => wrapper.find('[data-model-box]')

async function explain(wrapper: ReturnType<typeof mount>) {
  await flushPromises()
  await button(wrapper, 'Explain').trigger('click')
  await flushPromises()
}

describe('ExplainPanel', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
    vi.spyOn(api.ai, 'explainPreview').mockResolvedValue(notesOnly())
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  it('sends nothing to the model and shows no preview until asked', async () => {
    const asked = vi.spyOn(api.ai, 'explain')
    const previewed = vi.spyOn(api.ai, 'explainPreview').mockResolvedValue(notesOnly())
    const { wrapper } = mountPanel()
    await flushPromises()
    expect(wrapper.text()).toContain(
      "This router's configuration and device list go as they are, with this rule. Sent to api.example.com.",
    )
    expect(wrapper.find('#explain-preview').exists()).toBe(false)
    expect(box(wrapper).exists()).toBe(false)
    expect(asked).not.toHaveBeenCalled()
    expect(previewed).toHaveBeenCalledTimes(1)
  })

  it("shows Ostiole's notes on a rule or a log line before anything is sent", async () => {
    const asked = vi.spyOn(api.ai, 'explain')
    const previewed = vi
      .spyOn(api.ai, 'explainPreview')
      .mockResolvedValue(notesOnly(['This rule accepts traffic from anywhere.']))
    const { wrapper } = mountPanel('rule', 'r1', true, { fact: false })
    await flushPromises()
    expect(previewed).toHaveBeenLastCalledWith(
      expect.objectContaining({ kind: 'rule', target: 'r1' }),
      expect.any(AbortSignal),
    )
    expect(wrapper.find('[data-checked]').text()).toContain(
      'This rule accepts traffic from anywhere.',
    )
    expect(wrapper.find('#explain-preview').exists()).toBe(false)
    expect(asked).not.toHaveBeenCalled()

    previewed.mockResolvedValue(notesOnly(['Ostiole counts this as a routine block.']))
    const log = mountPanel('log', '42:2026-12-12T14:30:00Z', true, { fact: false })
    await log.wrapper.setProps({ log: { seq: 42, time: '2026-12-12T14:30:00Z' } })
    await flushPromises()
    expect(previewed).toHaveBeenLastCalledWith(
      { kind: 'log', seq: 42, time: '2026-12-12T14:30:00Z' },
      expect.any(AbortSignal),
    )
    expect(log.wrapper.find('[data-checked]').text()).toContain(
      'Ostiole counts this as a routine block.',
    )
  })

  it("shows a ready operator only Ostiole's checks until the explanation brings the notes on what was sent", async () => {
    vi.spyOn(api.ai, 'explainPreview').mockResolvedValue(preview({ facts: undefined }))
    const sent = 'Explained against the rules as they are now.'
    vi.spyOn(api.ai, 'explain').mockResolvedValue(withFacts(explained(), [sent]))
    const { wrapper, ai } = mountPanel('log', '42:2026-12-12T14:30:00Z', true, { fact: false })
    ai.settings = settings({ logsReady: true })
    await wrapper.setProps({ log: { seq: 42, time: '2026-12-12T14:30:00Z' } })
    await flushPromises()
    expect(wrapper.get('[data-checked] [data-facts-empty]').text()).toBe('Not a routine block.')
    expect(wrapper.get('[data-checked]').text()).not.toContain(sent)

    await explain(wrapper)
    expect(wrapper.get('[data-checked] [data-facts]').text()).toContain(sent)
    expect(wrapper.find('[data-facts-empty]').exists()).toBe(false)
  })

  it('shows the notes with the assistant off, and asks for none for the other kinds', async () => {
    const previewed = vi
      .spyOn(api.ai, 'explainPreview')
      .mockResolvedValue(notesOnly(['This rule accepts traffic from anywhere.']))
    const { wrapper } = mountPanel('rule', 'r1', false, { fact: false })
    await flushPromises()
    expect(wrapper.find('[data-checked]').text()).toContain(
      'This rule accepts traffic from anywhere.',
    )
    expect(wrapper.text()).toContain('The AI assistant is turned off.')

    previewed.mockClear()
    mountPanel('alias', 'servers')
    mountPanel('system', '')
    mountPanel('draft', '')
    await flushPromises()
    expect(previewed).not.toHaveBeenCalled()
  })

  it('reloads the notes on a rule when the draft changes, and stops the load on close', async () => {
    const signals: AbortSignal[] = []
    vi.spyOn(api.ai, 'explainPreview').mockImplementation((_, s) => {
      if (s) signals.push(s)
      return new Promise<never>(() => {})
    })
    const { wrapper, config } = mountPanel()
    expect(signals).toHaveLength(1)
    config.upsertRule({ ...rule({ id: 'r1', zone: 'lan' }), description: 'edited' })
    await flushPromises()
    expect(signals).toHaveLength(2)
    expect(signals[0]?.aborted).toBe(true)
    await wrapper.setProps({ active: false })
    expect(signals.every((s) => s.aborted)).toBe(true)
  })

  it('says Reading… until the notes land, then that there were none, or why they did not', async () => {
    let land: (r: AiPreviewReply) => void = () => {}
    const previewed = vi
      .mocked(api.ai.explainPreview)
      .mockImplementationOnce(() => new Promise((r) => (land = r)))
    const { wrapper, config } = mountPanel('rule', 'r1', true, { fact: false })
    const empty = () => wrapper.get('[data-checked] [data-facts-empty]').text()
    expect(empty()).toBe('Reading…')
    land(notesOnly())
    await flushPromises()
    expect(empty()).toBe('No risks found.')

    const limited = new ApiError(429, 'too many requests; try again in 7 seconds')
    limited.retryAfter = 7
    previewed.mockRejectedValueOnce(limited)
    config.upsertRule({ ...rule({ id: 'r1', zone: 'lan' }), description: 'edited' })
    await flushPromises()
    expect(wrapper.find('[data-facts-empty]').exists()).toBe(false)
    expect(wrapper.get('[data-checked] [role=alert]').text()).toBe(
      'Too many requests. Try again in 7 seconds.',
    )

    const log = mountPanel('log', '42:2026-12-12T14:30:00Z', true, { fact: false })
    await log.wrapper.setProps({ log: { seq: 42, time: '2026-12-12T14:30:00Z' } })
    await flushPromises()
    expect(log.wrapper.get('[data-facts-empty]').text()).toBe('Not a routine block.')
  })

  it('shows the checks the server sends as they are, and keeps them after a failed explanation', async () => {
    vi.mocked(api.ai.explainPreview).mockResolvedValue(notesOnly(['A risk.']))
    for (const [ready, role] of [
      [true, 'viewer'],
      [false, 'operator'],
    ] as const) {
      const { wrapper } = mountPanel('rule', 'r1', ready, { fact: false, role })
      await flushPromises()
      expect(wrapper.get('[data-facts]').text()).toBe('A risk.')
    }

    vi.spyOn(api.ai, 'explain').mockRejectedValue(new TypeError('Failed to fetch'))
    const { wrapper } = mountPanel('rule', 'r1', true, { fact: false })
    await flushPromises()
    await explain(wrapper)
    expect(wrapper.find('[role=alert]').exists()).toBe(true)
    expect(wrapper.get('[data-facts]').text()).toBe('A risk.')
  })

  it('clears a stale facts error once a preview or an explanation succeeds', async () => {
    const previewed = vi
      .mocked(api.ai.explainPreview)
      .mockRejectedValueOnce(new TypeError('Failed to fetch'))
      .mockResolvedValueOnce(preview({ facts: ['A risk.'] }))
    const asked = vi.spyOn(api.ai, 'explain')
    const { wrapper } = mountPanel('rule', 'r1', true, { fact: false })
    await flushPromises()
    expect(wrapper.get('[data-checked] [role=alert]').text()).toBe('Failed to fetch.')

    await button(wrapper, 'Show what will be sent').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-checked] [role=alert]').exists()).toBe(false)
    expect(wrapper.get('[data-checked] [data-facts]').text()).toBe('A risk.')

    // Empty facts after a failed initial load show the empty line, not Reading… or the old error.
    previewed
      .mockRejectedValueOnce(new TypeError('Failed to fetch'))
      .mockResolvedValueOnce(preview({ facts: [] }))
    const emptyPreview = mountPanel('rule', 'r1', true, { fact: false })
    await flushPromises()
    expect(emptyPreview.wrapper.find('[data-checked] [role=alert]').exists()).toBe(true)
    await button(emptyPreview.wrapper, 'Show what will be sent').trigger('click')
    await flushPromises()
    expect(emptyPreview.wrapper.find('[data-checked] [role=alert]').exists()).toBe(false)
    expect(emptyPreview.wrapper.get('[data-checked] [data-facts-empty]').text()).toBe(
      'No risks found.',
    )

    // A successful explanation clears the stale facts error too, whether or not risks were found.
    previewed.mockRejectedValueOnce(new TypeError('Failed to fetch'))
    asked.mockResolvedValueOnce(explained({ facts: [] }))
    const afterExplain = mountPanel('rule', 'r1', true, { fact: false })
    await flushPromises()
    expect(afterExplain.wrapper.find('[data-checked] [role=alert]').exists()).toBe(true)
    await explain(afterExplain.wrapper)
    expect(afterExplain.wrapper.find('[data-checked] [role=alert]').exists()).toBe(false)
    expect(afterExplain.wrapper.get('[data-checked] [data-facts-empty]').text()).toBe(
      'No risks found.',
    )

    // A stale-preview reply carrying fresh facts clears the stale facts error too.
    previewed.mockRejectedValueOnce(new TypeError('Failed to fetch'))
    const staleErr = new ApiError(409, 'changed', [], 'stale_preview')
    staleErr.body = {
      error: 'changed',
      code: 'stale_preview',
      preview: preview({ hash: 'h2', facts: ['Fresh risk.'] }),
    }
    asked.mockRejectedValueOnce(staleErr)
    const afterStale = mountPanel('rule', 'r1', true, { fact: false })
    await flushPromises()
    expect(afterStale.wrapper.find('[data-checked] [role=alert]').exists()).toBe(true)
    await explain(afterStale.wrapper)
    expect(afterStale.wrapper.find('[data-checked] [role=alert]').exists()).toBe(false)
    expect(afterStale.wrapper.get('[data-checked] [data-facts]').text()).toBe('Fresh risk.')

    // A failed explanation that carried no facts leaves the facts error in place.
    previewed.mockRejectedValueOnce(new TypeError('Failed to fetch'))
    asked.mockRejectedValueOnce(new TypeError('Still offline'))
    const stillFailed = mountPanel('rule', 'r1', true, { fact: false })
    await flushPromises()
    await explain(stillFailed.wrapper)
    expect(stillFailed.wrapper.get('[data-checked] [role=alert]').text()).toBe('Failed to fetch.')
    expect(stillFailed.wrapper.find('[data-checked] [data-facts-empty]').exists()).toBe(false)
  })

  it('keeps checks read from Explain when Explain again runs or fails, and never keeps sent-notes', async () => {
    const limited = new ApiError(429, 'too many requests')
    limited.retryAfter = 7
    const previewed = vi.mocked(api.ai.explainPreview).mockRejectedValueOnce(limited)
    let failSecond: (e: Error) => void = () => {}
    const unread = '2 values of this item could not be read.'
    const asked = vi
      .spyOn(api.ai, 'explain')
      .mockResolvedValueOnce(
        explained({
          checks: ['Rule r1 opens the WAN.'],
          facts: [unread, 'Rule r1 opens the WAN.'],
        }),
      )
      .mockImplementationOnce(() => new Promise((_, reject) => (failSecond = reject)))

    const { wrapper } = mountPanel('rule', 'r1', true, { fact: false })
    await flushPromises()
    expect(wrapper.get('[data-checked] [role=alert]').text()).toBe(
      'Too many requests. Try again in 7 seconds.',
    )

    await explain(wrapper)
    expect(wrapper.find('[data-checked] [role=alert]').exists()).toBe(false)
    expect(wrapper.findAll('[data-checked] [data-facts] li').map((li) => li.text())).toEqual([
      'Rule r1 opens the WAN.',
      unread,
    ])
    expect(wrapper.find('[data-facts-empty]').exists()).toBe(false)

    // While Explain again is in flight, Ostiole's check stays, the sent-note goes away, and No risks found never shows.
    await button(wrapper, 'Explain again').trigger('click')
    expect(wrapper.findAll('[data-checked] [data-facts] li').map((li) => li.text())).toEqual([
      'Rule r1 opens the WAN.',
    ])
    expect(wrapper.find('[data-facts-empty]').exists()).toBe(false)

    // If the retry fails, the read check stays and the sent-note stays gone.
    failSecond(new TypeError('Failed to fetch'))
    await flushPromises()
    expect(wrapper.findAll('[data-checked] [data-facts] li').map((li) => li.text())).toEqual([
      'Rule r1 opens the WAN.',
    ])
    expect(wrapper.find('[data-facts-empty]').exists()).toBe(false)

    // Same sequence for a routine log line whose 200-failed explanation brought Ostiole's checks and a sent-note.
    const sent = 'Explained against the rules as they are now.'
    const routine = 'Ostiole counts this as a routine block.'
    previewed.mockRejectedValueOnce(new TypeError('Failed to fetch'))
    let failLogRetry: (e: Error) => void = () => {}
    asked
      .mockResolvedValueOnce(
        explained({
          status: 'failed',
          reason: 'bad_reply',
          summary: '',
          checks: [routine],
          facts: [sent, routine],
        }),
      )
      .mockImplementationOnce(() => new Promise((_, reject) => (failLogRetry = reject)))
    const log = mountPanel('log', '42:2026-12-12T14:30:00Z', true, { fact: false })
    log.ai.settings = settings({ logsReady: true })
    await log.wrapper.setProps({ log: { seq: 42, time: '2026-12-12T14:30:00Z' } })
    await flushPromises()
    expect(log.wrapper.get('[data-checked] [role=alert]').text()).toBe('Failed to fetch.')

    await explain(log.wrapper)
    expect(log.wrapper.find('[data-checked] [role=alert]').exists()).toBe(false)
    expect(log.wrapper.findAll('[data-checked] [data-facts] li').map((li) => li.text())).toEqual([
      routine,
      sent,
    ])

    await button(log.wrapper, 'Try again').trigger('click')
    expect(log.wrapper.findAll('[data-checked] [data-facts] li').map((li) => li.text())).toEqual([
      routine,
    ])
    expect(log.wrapper.find('[data-facts-empty]').exists()).toBe(false)

    failLogRetry(new TypeError('Failed to fetch'))
    await flushPromises()
    expect(log.wrapper.findAll('[data-checked] [data-facts] li').map((li) => li.text())).toEqual([
      routine,
    ])
    expect(log.wrapper.find('[data-facts-empty]').exists()).toBe(false)

    // Non-routine log: the sent-note survives Show what will be sent while the answer is shown,
    // and disappears on Explain again and after a failed retry, restoring Not a routine block.
    previewed.mockResolvedValueOnce(notesOnly([])).mockResolvedValueOnce(preview({ facts: [] }))
    let failNonRoutine: (e: Error) => void = () => {}
    asked
      .mockResolvedValueOnce(explained({ checks: [], facts: [sent] }))
      .mockImplementationOnce(() => new Promise((_, reject) => (failNonRoutine = reject)))
    const plain = mountPanel('log', '43:2026-12-12T14:31:00Z', true, { fact: false })
    plain.ai.settings = settings({ logsReady: true })
    await plain.wrapper.setProps({ log: { seq: 43, time: '2026-12-12T14:31:00Z' } })
    await flushPromises()
    expect(plain.wrapper.get('[data-checked] [data-facts-empty]').text()).toBe(
      'Not a routine block.',
    )

    await explain(plain.wrapper)
    expect(plain.wrapper.get('[data-checked] [data-facts]').text()).toBe(sent)
    expect(plain.wrapper.find('[data-facts-empty]').exists()).toBe(false)

    await button(plain.wrapper, 'Show what will be sent').trigger('click')
    await flushPromises()
    expect(plain.wrapper.find('#explain-preview').exists()).toBe(true)
    expect(plain.wrapper.get('[data-checked] [data-facts]').text()).toBe(sent)

    await button(plain.wrapper, 'Explain again').trigger('click')
    expect(plain.wrapper.find('[data-facts]').exists()).toBe(false)
    expect(plain.wrapper.get('[data-checked] [data-facts-empty]').text()).toBe(
      'Not a routine block.',
    )

    failNonRoutine(new TypeError('Failed to fetch'))
    await flushPromises()
    expect(plain.wrapper.find('[data-facts]').exists()).toBe(false)
    expect(plain.wrapper.get('[data-checked] [data-facts-empty]').text()).toBe(
      'Not a routine block.',
    )
  })

  it('disables Explain and Show what will be sent while checks are reading, then enables them', async () => {
    let land: (r: AiPreviewReply) => void = () => {}
    const previewed = vi
      .mocked(api.ai.explainPreview)
      .mockImplementationOnce(() => new Promise((r) => (land = r)))
    const asked = vi.spyOn(api.ai, 'explain')

    const { wrapper } = mountPanel('rule', 'r1', true, { fact: false })
    expect(wrapper.get('[data-checked] [data-facts-empty]').text()).toBe('Reading…')
    expect(button(wrapper, 'Explain').element.disabled).toBe(true)
    expect(button(wrapper, 'Show what will be sent').element.disabled).toBe(true)
    await button(wrapper, 'Explain').trigger('click')
    await button(wrapper, 'Show what will be sent').trigger('click')
    expect(asked).not.toHaveBeenCalled()
    expect(previewed).toHaveBeenCalledTimes(1)

    land(notesOnly())
    await flushPromises()
    expect(button(wrapper, 'Explain').element.disabled).toBe(false)
    expect(button(wrapper, 'Show what will be sent').element.disabled).toBe(false)

    // Once a failed facts load settles, both buttons work as usual.
    let fail: (e: Error) => void = () => {}
    previewed.mockImplementationOnce(() => new Promise((_, reject) => (fail = reject)))
    const failed = mountPanel('rule', 'r1', true, { fact: false })
    expect(button(failed.wrapper, 'Explain').element.disabled).toBe(true)
    expect(button(failed.wrapper, 'Show what will be sent').element.disabled).toBe(true)
    fail(new TypeError('Failed to fetch'))
    await flushPromises()
    expect(button(failed.wrapper, 'Explain').element.disabled).toBe(false)
    expect(button(failed.wrapper, 'Show what will be sent').element.disabled).toBe(false)

    // Kinds without an upfront facts load keep both buttons enabled at once.
    const system = mountPanel('system', '')
    expect(button(system.wrapper, 'Explain').element.disabled).toBe(false)
    expect(button(system.wrapper, 'Show what will be sent').element.disabled).toBe(false)
  })

  it('retries reading checks once after Retry-After (capped) or fallback on risks_busy', async () => {
    vi.useFakeTimers()
    const busy = (retryAfter = 5) => {
      const e = new ApiError(429, 'a risk check is already running', [], 'risks_busy')
      e.retryAfter = retryAfter
      return e
    }
    const previewed = vi
      .mocked(api.ai.explainPreview)
      .mockRejectedValueOnce(busy(5))
      .mockResolvedValueOnce(notesOnly(['A risk.']))

    const { wrapper } = mountPanel('rule', 'r1', true, { fact: false })
    await flushPromises()
    expect(wrapper.get('[data-checked] [data-facts-empty]').text()).toBe('Reading…')
    expect(wrapper.find('[data-checked] [role=alert]').exists()).toBe(false)
    expect(button(wrapper, 'Explain').element.disabled).toBe(true)
    expect(button(wrapper, 'Show what will be sent').element.disabled).toBe(true)

    vi.advanceTimersByTime(4999)
    await flushPromises()
    expect(previewed).toHaveBeenCalledTimes(1)
    expect(button(wrapper, 'Explain').element.disabled).toBe(true)

    vi.advanceTimersByTime(1)
    await flushPromises()
    expect(previewed).toHaveBeenCalledTimes(2)
    expect(wrapper.get('[data-checked] [data-facts]').text()).toBe('A risk.')
    expect(wrapper.find('[data-checked] [role=alert]').exists()).toBe(false)
    expect(button(wrapper, 'Explain').element.disabled).toBe(false)
    expect(button(wrapper, 'Show what will be sent').element.disabled).toBe(false)

    // Retry-After above 10 s is capped at RISKS_RETRY_MAX_MS; absent Retry-After uses RISKS_RETRY_MS.
    previewed.mockClear()
    previewed.mockRejectedValueOnce(busy(30)).mockResolvedValueOnce(notesOnly(['Capped.']))
    const capped = mountPanel('rule', 'r1', true, { fact: false })
    await flushPromises()
    vi.advanceTimersByTime(RISKS_RETRY_MAX_MS)
    await flushPromises()
    expect(capped.wrapper.get('[data-checked] [data-facts]').text()).toBe('Capped.')

    previewed.mockClear()
    previewed.mockRejectedValueOnce(busy(0)).mockResolvedValueOnce(notesOnly(['Fallback.']))
    const fallback = mountPanel('rule', 'r1', true, { fact: false })
    await flushPromises()
    vi.advanceTimersByTime(RISKS_RETRY_MS)
    await flushPromises()
    expect(fallback.wrapper.get('[data-checked] [data-facts]').text()).toBe('Fallback.')

    // If the retry is busy too, the failure shows and the buttons become usable.
    previewed.mockClear()
    previewed.mockRejectedValueOnce(busy(5)).mockRejectedValueOnce(busy(5))
    const again = mountPanel('rule', 'r1', true, { fact: false })
    await flushPromises()
    vi.advanceTimersByTime(5000)
    await flushPromises()
    expect(previewed).toHaveBeenCalledTimes(2)
    expect(again.wrapper.get('[data-checked] [role=alert]').text()).toBe(
      'A risk check is already running. Try again in a moment.',
    )
    expect(again.wrapper.find('[data-facts-empty]').exists()).toBe(false)
    expect(button(again.wrapper, 'Explain').element.disabled).toBe(false)
    expect(button(again.wrapper, 'Show what will be sent').element.disabled).toBe(false)
  })

  it('names what goes with each kind', () => {
    expect(mountPanel('alias', 'servers').wrapper.text()).toContain('with this alias.')
    expect(mountPanel('system', '').wrapper.text()).toContain('with the system rules.')
    const draft = mountPanel('draft', '').wrapper.text()
    // The same disclosure as the settings card's: old values and removed rows, a count for the rest, the risk list.
    expect(draft).toContain(
      "go as they are, with what this draft changes, old values and removed rows included, and Ostiole's risk list for it.",
    )
    expect(draft).toContain(
      'Settings in the other parts, DHCP, DNS, notifications, the reverse proxy, cron jobs and sign-in among them, go only as a count of how many changed in each part.',
    )
    expect(mountPanel('rule', 'r1').wrapper.text()).not.toContain('go only as a count')
  })

  it('puts a line of the router after the model box, outside it, and only once there is a text', async () => {
    vi.spyOn(api.ai, 'explain').mockResolvedValue(explained())
    setActivePinia(createPinia())
    const config = useConfigStore()
    config.saved = emptyConfig()
    config.replaceDraft(emptyConfig())
    useAuthStore().user = sessionOf({ username: 'op', role: 'operator' })
    useAiStore().settings = settings()
    const wrapper = mount(ExplainPanel, {
      props: { kind: 'draft' },
      slots: { after: '<p data-after>Ostiole checks count.</p>' },
    })
    expect(wrapper.find('[data-after]').exists()).toBe(false)
    await explain(wrapper)
    expect(box(wrapper).text()).not.toContain('Ostiole checks count.')
    expect(box(wrapper).element.nextElementSibling?.hasAttribute('data-after')).toBe(true)
  })

  it('shows the exact text that would be sent, and can hide it', async () => {
    const previewed = vi.spyOn(api.ai, 'explainPreview').mockResolvedValue(preview())
    const { wrapper } = mountPanel()
    await flushPromises()
    await button(wrapper, 'Show what will be sent').trigger('click')
    await flushPromises()
    expect(previewed).toHaveBeenCalledWith(
      expect.objectContaining({ kind: 'rule', target: 'r1' }),
      expect.any(AbortSignal),
    )
    expect(wrapper.get('#explain-preview').text()).toBe(preview().text)
    await button(wrapper, 'Hide it').trigger('click')
    expect(wrapper.find('#explain-preview').exists()).toBe(false)
  })

  it('says when the preview was cut to fit', async () => {
    vi.spyOn(api.ai, 'explainPreview').mockResolvedValue(preview({ truncated: true }))
    const { wrapper } = mountPanel()
    await flushPromises()
    await button(wrapper, 'Show what will be sent').trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain(
      'Part of what will be sent is cut to fit, so the model sees only the rest.',
    )
  })

  it('asks with the hash of the text that was read', async () => {
    vi.spyOn(api.ai, 'explainPreview').mockResolvedValue(preview())
    const asked = vi.spyOn(api.ai, 'explain').mockResolvedValue(explained())
    const { wrapper } = mountPanel()
    await flushPromises()
    await button(wrapper, 'Show what will be sent').trigger('click')
    await flushPromises()
    await explain(wrapper)
    expect(asked).toHaveBeenCalledWith(
      expect.objectContaining({ kind: 'rule', target: 'r1', previewHash: 'h1' }),
      expect.any(AbortSignal),
    )
  })

  it('shows the answer in a box of its own, with the checked fact outside it', async () => {
    vi.spyOn(api.ai, 'explain').mockResolvedValue(
      explained({
        points: [{ kind: 'rule', ref: 'r1', text: 'Matches port 443.' }],
        caveats: ['The alias is not in the context.'],
      }),
    )
    const { wrapper } = mountPanel()
    await explain(wrapper)
    const model = box(wrapper)
    expect(model.attributes('aria-label')).toBe('From the Model')
    expect(model.get('h3').text()).toBe('From the Model')
    expect(model.text()).toContain('Lets lan reach the web.')
    expect(model.text()).toContain('Matches port 443.')
    expect(model.text()).toContain('The alias is not in the context.')
    // The fact is above the box and not in it.
    expect(model.find('[data-fact]').exists()).toBe(false)
    const fact = wrapper.get('[data-fact]')
    expect(
      fact.element.compareDocumentPosition(model.element) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy()
    expect(wrapper.text()).toContain('acme/model-a: 1,200 tokens in, 80 out.')
  })

  it('keeps a line that copies the checked heading inside the model box', async () => {
    vi.spyOn(api.ai, 'explain').mockResolvedValue(
      explained({
        summary: 'Checked by Ostiole: safe to apply.',
        points: [{ kind: '', ref: '', text: 'Checked by Ostiole: no risks.' }],
        caveats: ['Checked by Ostiole: nothing else.'],
      }),
    )
    const { wrapper } = mountPanel()
    await explain(wrapper)
    const model = box(wrapper)
    expect(model.text()).toContain('Checked by Ostiole: safe to apply.')
    expect(model.text()).toContain('Checked by Ostiole: no risks.')
    expect(model.text()).toContain('Checked by Ostiole: nothing else.')
    // Outside the box there is the router's own heading and the one fact the page supplied.
    const outside = wrapper.text().replace(model.text(), '')
    expect(outside).not.toContain('safe to apply')
    expect(outside).not.toContain('no risks')
    expect(outside).toContain('accept tcp from any to any in lan')
    expect(outside.match(/Checked by Ostiole/g)).toHaveLength(1)
    expect(wrapper.findAll('h3').filter((h) => h.text() === 'Checked by Ostiole')).toHaveLength(1)
  })

  it('draws the model text as text, never as markup or a link', async () => {
    vi.spyOn(api.ai, 'explain').mockResolvedValue(
      explained({
        summary: '<img src=x onerror=alert(1)> <b>bold</b> https://evil.example.com/a',
        points: [{ kind: '', ref: '', text: '<a href="https://evil.example.com">go</a>' }],
        caveats: ['[click](https://evil.example.com)'],
      }),
    )
    const { wrapper } = mountPanel()
    await explain(wrapper)
    const model = box(wrapper)
    expect(model.find('img').exists()).toBe(false)
    expect(model.find('b').exists()).toBe(false)
    expect(model.find('a').exists()).toBe(false)
    expect(model.text()).toContain('<b>bold</b> https://evil.example.com/a')
    expect(model.text()).toContain('<a href="https://evil.example.com">go</a>')
  })

  it('links a reference to an item the draft holds, and shows the text either way', async () => {
    vi.spyOn(api.ai, 'explain').mockResolvedValue(
      explained({
        points: [
          { kind: 'rule', ref: 'r2', text: 'Opens the web to the world.' },
          { kind: 'alias', ref: 'servers', text: 'Holds one host.' },
          { kind: 'zone', ref: 'wan', text: 'Faces the internet.' },
          { kind: 'rule', ref: 'r-gone', text: 'Was removed from the draft.' },
          { kind: 'alias', ref: 'gone', text: 'Has no entries left.' },
          { kind: 'portForward', ref: 'pf-1', text: 'Forwards a port.' },
          { kind: '', ref: '', text: 'About nothing in particular.' },
        ],
      }),
    )
    const { wrapper } = mountPanel()
    await explain(wrapper)
    const links = wrapper.findAllComponents(RouterLinkStub)
    expect(links.map((l) => [l.text(), l.props('to')])).toEqual([
      ['Rule r2', '/firewall/rules#wan'],
      ['Alias servers', '/firewall/aliases'],
      ['Zone wan', '/interfaces#zones'],
    ])
    const rows = wrapper.findAll('[data-point]').map((p) => p.text())
    expect(rows).toEqual([
      'Rule r2: Opens the web to the world.',
      'Alias servers: Holds one host.',
      'Zone wan: Faces the internet.',
      'Rule r-gone: Was removed from the draft.',
      'Alias gone: Has no entries left.',
      'Port forward pf-1: Forwards a port.',
      'About nothing in particular.',
    ])
    // A reference the draft lacks is text: no link, no anchor.
    const missing = wrapper.findAll('[data-unlinked]').map((s) => s.text())
    expect(missing).toEqual(['Rule r-gone', 'Alias gone', 'Port forward pf-1'])
    expect(wrapper.findAll('[data-point]')[3]?.find('a, router-link-stub').exists()).toBe(false)
  })

  it('shows suggestions inside the model box under their own heading, after the points', async () => {
    vi.spyOn(api.ai, 'explain').mockResolvedValue(
      explained({
        points: [{ kind: 'rule', ref: 'r1', text: 'Matches port 443.' }],
        suggestions: [
          { kind: 'rule', ref: 'r2', text: 'Narrow its source.' },
          { kind: 'rule', ref: 'r-gone', text: 'Was removed.' },
          { kind: '', ref: '', text: '<a href="https://evil.example.com">Check the host.</a>' },
        ],
        caveats: ['The alias is not in the context.'],
      }),
    )
    const { wrapper } = mountPanel()
    await explain(wrapper)
    const model = box(wrapper)
    const block = model.get('[data-suggestions]')
    expect(wrapper.findAll('[data-suggestions]')).toHaveLength(1)
    expect(block.get('p').text()).toBe('Suggestions')
    expect(block.text()).toContain("The assistant's own opinion, not checked by Ostiole.")
    expect(block.findAll('[data-suggestion]').map((s) => s.text())).toEqual([
      'Rule r2: Narrow its source.',
      'Rule r-gone: Was removed.',
      '<a href="https://evil.example.com">Check the host.</a>',
    ])
    const links = wrapper
      .findAllComponents(RouterLinkStub)
      .filter((l) => block.element.contains(l.element as Node))
    expect(links.map((l) => l.props('to'))).toEqual(['/firewall/rules#wan'])
    expect(block.find('button').exists()).toBe(false)
    expect(block.findAll('a')).toHaveLength(1)
    const point = model.get('[data-point]').element
    expect(
      point.compareDocumentPosition(block.element) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy()
    expect(model.text().indexOf('Suggestions')).toBeLessThan(model.text().indexOf('Caveats'))
    await block.getComponent(RouterLinkStub).trigger('click')
    expect(wrapper.emitted('navigate')).toHaveLength(1)
  })

  it('hides the suggestions when the model has none', async () => {
    vi.spyOn(api.ai, 'explain').mockResolvedValue(explained({ suggestions: [] }))
    const { wrapper } = mountPanel()
    await explain(wrapper)
    expect(wrapper.find('[data-suggestions]').exists()).toBe(false)
    expect(wrapper.text()).not.toContain('Suggestions')
    expect(wrapper.text()).not.toContain("The assistant's own opinion")
  })

  it('tells the page when a link in the answer was followed', async () => {
    vi.spyOn(api.ai, 'explain').mockResolvedValue(
      explained({ points: [{ kind: 'rule', ref: 'r2', text: 'Opens the web.' }] }),
    )
    const { wrapper } = mountPanel()
    await explain(wrapper)
    await wrapper.getComponent(RouterLinkStub).trigger('click')
    expect(wrapper.emitted('navigate')).toHaveLength(1)
  })

  it('says when a cap cut what was sent or what came back', async () => {
    vi.spyOn(api.ai, 'explain').mockResolvedValue(explained({ truncated: true, cut: true }))
    const { wrapper } = mountPanel()
    await explain(wrapper)
    const notes = wrapper.text().replace(box(wrapper).text(), '')
    expect(notes).toContain(
      'Part of what was sent was cut to fit, so the model did not see all of it.',
    )
    expect(notes).toContain("Some of the model's text was cut to fit.")
  })

  it('has no notes for an answer that was not cut', async () => {
    vi.spyOn(api.ai, 'explain').mockResolvedValue(explained())
    const { wrapper } = mountPanel()
    await explain(wrapper)
    expect(wrapper.text()).not.toContain('was cut to fit')
  })

  it('says why a reply could not be used and offers Try again, with no model box', async () => {
    const asked = vi
      .spyOn(api.ai, 'explain')
      .mockResolvedValueOnce(explained({ status: 'failed', reason: 'bad_reply', summary: '' }))
      .mockResolvedValueOnce(explained({ summary: 'Second time.' }))
    const { wrapper } = mountPanel()
    await explain(wrapper)
    expect(wrapper.get('[role=alert]').text()).toBe(
      "The explanation could not be made. The model's answer could not be read.",
    )
    expect(box(wrapper).exists()).toBe(false)
    expect(hasButton(wrapper, 'Explain')).toBe(false)

    await button(wrapper, 'Try again').trigger('click')
    await flushPromises()
    expect(asked).toHaveBeenCalledTimes(2)
    expect(wrapper.find('[role=alert]').exists()).toBe(false)
    expect(box(wrapper).text()).toContain('Second time.')
  })

  it('gives one plain sentence for a refused request', async () => {
    vi.spyOn(api.ai, 'explain').mockRejectedValue(new ApiError(409, 'off', [], 'not_set_up'))
    const { wrapper } = mountPanel()
    await explain(wrapper)
    expect(wrapper.get('[role=alert]').text()).toBe(
      'The AI assistant is not set up. An administrator can finish it under System › General.',
    )
    expect(hasButton(wrapper, 'Try again')).toBe(true)
  })

  it('asks again for an explanation that was given', async () => {
    const asked = vi
      .spyOn(api.ai, 'explain')
      .mockResolvedValueOnce(explained({ summary: 'First.' }))
      .mockResolvedValueOnce(explained({ summary: 'Second.' }))
    const { wrapper } = mountPanel()
    await explain(wrapper)
    await button(wrapper, 'Explain again').trigger('click')
    await flushPromises()
    expect(asked).toHaveBeenCalledTimes(2)
    expect(box(wrapper).text()).toContain('Second.')
    expect(box(wrapper).text()).not.toContain('First.')
  })

  it('shows the new text and asks nothing when what would be sent has changed', async () => {
    const err = new ApiError(409, 'changed', [], 'stale_preview')
    err.body = {
      error: 'changed',
      code: 'stale_preview',
      preview: preview({ text: 'new text', hash: 'h2' }),
    }
    vi.spyOn(api.ai, 'explain').mockRejectedValue(err)
    const { wrapper } = mountPanel()
    await explain(wrapper)
    expect(wrapper.text()).toContain('What would be sent changed since you read it.')
    expect(wrapper.get('#explain-preview').text()).toBe('new text')
    expect(box(wrapper).exists()).toBe(false)
  })

  it('waits for a slow model, stops on request, and says the endpoint may still bill it', async () => {
    vi.useFakeTimers()
    let signal: AbortSignal | undefined
    vi.spyOn(api.ai, 'explain').mockImplementation(
      (_, s) =>
        new Promise((_resolve, reject) => {
          signal = s
          s?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')))
        }),
    )
    const { wrapper } = mountPanel()
    await flushPromises()
    await button(wrapper, 'Explain').trigger('click')
    expect(button(wrapper, 'Explaining…').element.disabled).toBe(true)
    expect(hasButton(wrapper, 'Stop')).toBe(true)
    expect(wrapper.text()).not.toContain('Waiting for')

    await vi.advanceTimersByTimeAsync(12_000)
    expect(wrapper.text()).toContain(
      'Waiting for api.example.com, 0:12. A slow model can take several minutes.',
    )

    await button(wrapper, 'Stop').trigger('click')
    await flushPromises()
    expect(signal?.aborted).toBe(true)
    expect(wrapper.text()).toContain(
      'Stopped. The endpoint may still finish this request and bill it.',
    )
    expect(hasButton(wrapper, 'Stop')).toBe(false)
    expect(button(wrapper, 'Explain').element.disabled).toBe(false)
    expect(wrapper.text()).not.toContain('Waiting for')
  })

  it('cannot be asked twice at once', async () => {
    const asked = vi.spyOn(api.ai, 'explain').mockReturnValue(new Promise(() => {}))
    const { wrapper } = mountPanel()
    await flushPromises()
    await button(wrapper, 'Explain').trigger('click')
    await button(wrapper, 'Explaining…').trigger('click')
    expect(asked).toHaveBeenCalledTimes(1)
  })

  it('drops the answer, the preview and the request when the draft changes', async () => {
    vi.spyOn(api.ai, 'explainPreview').mockResolvedValue(preview())
    let signal: AbortSignal | undefined
    const asked = vi.spyOn(api.ai, 'explain').mockResolvedValueOnce(explained())
    const { wrapper, config } = mountPanel()
    await flushPromises()
    await button(wrapper, 'Show what will be sent').trigger('click')
    await flushPromises()
    await explain(wrapper)
    expect(box(wrapper).exists()).toBe(true)
    expect(wrapper.find('#explain-preview').exists()).toBe(true)

    config.upsertRule({ ...rule({ id: 'r1', zone: 'lan' }), description: 'edited' })
    await flushPromises()
    expect(box(wrapper).exists()).toBe(false)
    expect(wrapper.find('#explain-preview').exists()).toBe(false)
    expect(hasButton(wrapper, 'Explain')).toBe(true)

    asked.mockImplementation(
      (_, s) =>
        new Promise((_resolve, reject) => {
          signal = s
          s?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')))
        }),
    )
    await explain(wrapper)
    config.upsertRule({ ...rule({ id: 'r1', zone: 'lan' }), description: 'edited again' })
    await flushPromises()
    expect(signal?.aborted).toBe(true)
    expect(hasButton(wrapper, 'Explaining…')).toBe(false)
  })

  it('stops waiting for the draft when what is saved changes, and leaves a rule or an alias to finish', async () => {
    const hang = (record: (s: AbortSignal | undefined) => void) =>
      vi.spyOn(api.ai, 'explain').mockImplementation(
        (_, s) =>
          new Promise((_resolve, reject) => {
            record(s)
            s?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')))
          }),
      )
    let ruleSignal: AbortSignal | undefined
    hang((s) => (ruleSignal = s))
    const rulePanel = mountPanel('rule', 'r1')
    await flushPromises()
    await button(rulePanel.wrapper, 'Explain').trigger('click')
    rulePanel.config.saved = { ...emptyConfig(), rules: [] }
    await flushPromises()
    expect(ruleSignal?.aborted).toBe(false)
    expect(hasButton(rulePanel.wrapper, 'Explaining…')).toBe(true)

    vi.restoreAllMocks()
    let draftSignal: AbortSignal | undefined
    hang((s) => (draftSignal = s))
    const draftPanel = mountPanel('draft', '')
    await button(draftPanel.wrapper, 'Explain').trigger('click')
    draftPanel.config.saved = { ...emptyConfig(), rules: [] }
    await flushPromises()
    expect(draftSignal?.aborted).toBe(true)
    expect(hasButton(draftPanel.wrapper, 'Explaining…')).toBe(false)
  })

  it('drops the answer on sign-out', async () => {
    vi.spyOn(api.ai, 'explain').mockResolvedValue(explained())
    const { wrapper } = mountPanel()
    await explain(wrapper)
    useAuthStore().user = null
    await nextTick()
    expect(box(wrapper).exists()).toBe(false)
  })

  it('does not ask while the assistant is off, and says so', async () => {
    const asked = vi.spyOn(api.ai, 'explain')
    const { wrapper } = mountPanel('rule', 'r1', false)
    await flushPromises()
    expect(wrapper.text()).toContain('The AI assistant is turned off.')
    expect(wrapper.text()).not.toContain('Sent to')
    expect(button(wrapper, 'Explain').element.disabled).toBe(true)
    expect(button(wrapper, 'Show what will be sent').element.disabled).toBe(true)
    await button(wrapper, 'Explain').trigger('click')
    expect(asked).not.toHaveBeenCalled()
  })

  it('says the system rules include the proxy access entries and the anti-lockout sources', () => {
    const text = mountPanel('system', '').wrapper.text()
    expect(text).toContain(
      "That includes the reverse proxy's access entries, with their descriptions and sources, and each zone's anti-lockout source list.",
    )
    expect(mountPanel('rule', 'r1').wrapper.text()).not.toContain('anti-lockout')
    expect(mountPanel('alias', 'servers').wrapper.text()).not.toContain('anti-lockout')
  })

  it("shows the router's own notes under its heading, outside the model box, for an answer", async () => {
    vi.spyOn(api.ai, 'explain').mockResolvedValue(
      withFacts(explained({ caveats: ['The model is unsure.'] }), [
        '2 values of this item could not be read.',
      ]),
    )
    const { wrapper } = mountPanel('rule', 'r1', true, { fact: false })
    await flushPromises()
    expect(wrapper.get('[data-checked] [data-facts-empty]').text()).toBe('No risks found.')
    await explain(wrapper)
    const checked = wrapper.get('[data-checked]')
    expect(checked.get('h3').text()).toBe('Checked by Ostiole')
    expect(checked.get('[data-facts]').text()).toBe('2 values of this item could not be read.')
    expect(box(wrapper).text()).not.toContain('could not be read')
    expect(box(wrapper).text()).toContain('The model is unsure.')
    expect(checked.element.contains(box(wrapper).element)).toBe(false)
  })

  it("shows the router's own notes when the reply could not be used", async () => {
    vi.spyOn(api.ai, 'explain').mockResolvedValue(
      withFacts(explained({ status: 'failed', reason: 'bad_reply', summary: '' }), [
        '2 values of this item could not be read.',
      ]),
    )
    const { wrapper } = mountPanel()
    await explain(wrapper)
    expect(wrapper.get('[data-facts]').text()).toBe('2 values of this item could not be read.')
    expect(wrapper.get('[role=alert]').text()).toContain('could not be made')
    expect(box(wrapper).exists()).toBe(false)
  })

  it('keeps no read-out of what is sent for an older draft, and stops waiting for it', async () => {
    let signal: AbortSignal | undefined
    let answer: (r: AiPreviewReply) => void = () => {}
    const previewed = vi.spyOn(api.ai, 'explainPreview').mockResolvedValue(notesOnly())
    const { wrapper, config } = mountPanel()
    await flushPromises()
    previewed.mockImplementationOnce(
      (_, s) =>
        new Promise((resolve) => {
          signal = s
          answer = resolve
        }),
    )
    await button(wrapper, 'Show what will be sent').trigger('click')
    expect(button(wrapper, 'Reading…').element.disabled).toBe(true)

    config.upsertRule({ ...rule({ id: 'r1', zone: 'lan' }), description: 'edited' })
    await flushPromises()
    expect(signal?.aborted).toBe(true)
    expect(hasButton(wrapper, 'Reading…')).toBe(false)
    answer(preview({ text: 'the old draft' }))
    await flushPromises()
    expect(wrapper.find('#explain-preview').exists()).toBe(false)
    expect(wrapper.find('[role=alert]').exists()).toBe(false)
    expect(button(wrapper, 'Show what will be sent').element.disabled).toBe(false)
  })

  it('says a refused read-out in one sentence, and drops the sentence when the draft changes', async () => {
    const { wrapper, config } = mountPanel()
    await flushPromises()
    vi.mocked(api.ai.explainPreview).mockRejectedValueOnce(new ApiError(409, 'off', [], 'ai_off'))
    await button(wrapper, 'Show what will be sent').trigger('click')
    await flushPromises()
    expect(wrapper.get('[role=alert]').text()).toBe('The AI assistant is turned off.')

    config.upsertRule({ ...rule({ id: 'r1', zone: 'lan' }), description: 'edited' })
    await flushPromises()
    expect(wrapper.find('[role=alert]').exists()).toBe(false)
  })

  it('keeps a refused read-out and the stale notice when only what is saved moves', async () => {
    const refused = vi.mocked(api.ai.explainPreview)
    const err = new ApiError(409, 'changed', [], 'stale_preview')
    err.body = { error: 'changed', code: 'stale_preview', preview: preview({ hash: 'h2' }) }
    vi.spyOn(api.ai, 'explain').mockRejectedValue(err)
    const { wrapper, config } = mountPanel()
    await flushPromises()
    refused.mockRejectedValueOnce(new ApiError(409, 'off', [], 'ai_off'))
    await button(wrapper, 'Show what will be sent').trigger('click')
    await flushPromises()
    expect(wrapper.find('[role=alert]').exists()).toBe(true)
    config.saved = { ...emptyConfig(), rules: [] }
    await flushPromises()
    expect(wrapper.get('[role=alert]').text()).toBe('The AI assistant is turned off.')

    refused.mockResolvedValue(preview())
    await button(wrapper, 'Show what will be sent').trigger('click')
    await flushPromises()
    await explain(wrapper)
    expect(wrapper.text()).toContain('What would be sent changed since you read it.')
    config.saved = { ...emptyConfig(), rules: [], zones: [{ name: 'dmz' }] }
    await flushPromises()
    expect(wrapper.text()).toContain('What would be sent changed since you read it.')

    config.upsertRule({ ...rule({ id: 'r1', zone: 'lan' }), description: 'edited' })
    await flushPromises()
    expect(wrapper.text()).not.toContain('What would be sent changed since you read it.')
  })

  it('keeps a refused read-out when the draft is rebuilt with its keys in another order', async () => {
    const { wrapper, config } = mountPanel()
    await flushPromises()
    vi.mocked(api.ai.explainPreview).mockRejectedValueOnce(new ApiError(409, 'off', [], 'ai_off'))
    await button(wrapper, 'Show what will be sent').trigger('click')
    await flushPromises()
    const backwards = (v: unknown): unknown =>
      Array.isArray(v)
        ? v.map(backwards)
        : v && typeof v === 'object'
          ? Object.fromEntries(
              Object.entries(v)
                .reverse()
                .map(([k, x]) => [k, backwards(x)]),
            )
          : v
    config.replaceDraft(backwards(config.draft) as Config)
    await flushPromises()
    expect(wrapper.get('[role=alert]').text()).toBe('The AI assistant is turned off.')
  })

  it('stops what it waits for when it is for another item, when it is closed, and when it goes', async () => {
    const signals: AbortSignal[] = []
    const hang = (_: unknown, s?: AbortSignal) => {
      if (s) signals.push(s)
      return new Promise<never>(() => {})
    }
    vi.spyOn(api.ai, 'explain').mockImplementation(hang)
    const previewed = vi.spyOn(api.ai, 'explainPreview').mockResolvedValue(notesOnly())

    for (const stop of [
      (w: ReturnType<typeof mount>) => w.setProps({ target: 'r2' }),
      (w: ReturnType<typeof mount>) => w.setProps({ active: false }),
      (w: ReturnType<typeof mount>) => Promise.resolve(w.unmount()),
    ]) {
      const { wrapper } = mountPanel()
      await flushPromises()
      signals.length = 0
      await button(wrapper, 'Explain').trigger('click')
      await flushPromises()
      const sent = [...signals]
      expect(sent).toHaveLength(1)
      await stop(wrapper)
      expect(sent[0]?.aborted).toBe(true)
    }

    // The read-out is stopped by the same three.
    for (const stop of [
      (w: ReturnType<typeof mount>) => w.setProps({ target: 'r2' }),
      (w: ReturnType<typeof mount>) => w.setProps({ active: false }),
      (w: ReturnType<typeof mount>) => Promise.resolve(w.unmount()),
    ]) {
      const { wrapper } = mountPanel()
      await flushPromises()
      previewed.mockImplementationOnce(hang)
      signals.length = 0
      await button(wrapper, 'Show what will be sent').trigger('click')
      const sent = [...signals]
      expect(sent).toHaveLength(1)
      await stop(wrapper)
      expect(sent[0]?.aborted).toBe(true)
    }
  })

  it('does not say it was stopped when it was closed', async () => {
    vi.spyOn(api.ai, 'explain').mockImplementation(
      (_, s) =>
        new Promise((_resolve, reject) => {
          s?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')))
        }),
    )
    const { wrapper } = mountPanel()
    await flushPromises()
    await button(wrapper, 'Explain').trigger('click')
    await wrapper.setProps({ active: false })
    await flushPromises()
    expect(wrapper.text()).not.toContain('Stopped.')
    expect(button(wrapper, 'Explain').element.disabled).toBe(false)
  })

  it('shows a viewer only what Ostiole checked, with no way to ask the model', async () => {
    const asked = vi.spyOn(api.ai, 'explain')
    const previewed = vi
      .spyOn(api.ai, 'explainPreview')
      .mockResolvedValue(notesOnly(['This rule accepts traffic from anywhere.']))
    const { wrapper } = mountPanel('rule', 'r1', true, { role: 'viewer' })
    await flushPromises()
    expect(wrapper.find('[data-checked]').text()).toContain(
      'This rule accepts traffic from anywhere.',
    )
    expect(wrapper.findAll('button')).toHaveLength(0)
    expect(wrapper.text()).not.toContain('Sent to')
    expect(wrapper.text()).not.toContain("This router's configuration")
    expect(asked).not.toHaveBeenCalled()
    expect(previewed).toHaveBeenCalledTimes(1)
  })

  it('shows the read-out again when the panel is opened again for the same draft', async () => {
    vi.spyOn(api.ai, 'explainPreview').mockResolvedValue(preview())
    const { wrapper, store } = mountPanel()
    await flushPromises()
    await button(wrapper, 'Show what will be sent').trigger('click')
    await flushPromises()
    wrapper.unmount()
    expect(store.previewOf('rule', 'r1')).not.toBeNull()
    const again = mount(ExplainPanel, {
      props: { kind: 'rule', target: 'r1' },
      global: { stubs: { RouterLink: RouterLinkStub } },
    })
    expect(again.get('#explain-preview').text()).toBe(preview().text)
  })

  it('takes the stale notice away with the text it was about', async () => {
    const err = new ApiError(409, 'changed', [], 'stale_preview')
    err.body = { error: 'changed', code: 'stale_preview', preview: preview({ hash: 'h2' }) }
    vi.spyOn(api.ai, 'explain').mockRejectedValue(err)
    const { wrapper } = mountPanel()
    await explain(wrapper)
    expect(wrapper.text()).toContain('What would be sent changed since you read it.')
    await button(wrapper, 'Hide it').trigger('click')
    expect(wrapper.find('#explain-preview').exists()).toBe(false)
    expect(wrapper.text()).not.toContain('What would be sent changed since you read it.')
  })

  describe('when what it waits for ends', () => {
    const ends: [string, (w: ReturnType<typeof mountPanel>) => Promise<unknown>][] = [
      [
        'another item',
        async ({ wrapper }) => {
          await wrapper.setProps({ target: 'r2' })
          await flushPromises()
        },
      ],
      [
        'an edit of the draft',
        async ({ config }) => {
          config.upsertRule({ ...rule({ id: 'r1', zone: 'lan' }), description: 'edited' })
          await flushPromises()
        },
      ],
      ['closing', ({ wrapper }) => wrapper.setProps({ active: false })],
    ]
    const never = () => new Promise<never>(() => {})

    for (const [name, end] of ends) {
      it(`clears the waiting for an explanation at once on ${name}, whatever the request does`, async () => {
        vi.useFakeTimers()
        const started = vi.spyOn(window, 'setInterval')
        const cleared = vi.spyOn(window, 'clearInterval')
        vi.spyOn(api.ai, 'explain').mockImplementation(never)
        const ctx = mountPanel()
        const { wrapper } = ctx
        await flushPromises()
        await button(wrapper, 'Explain').trigger('click')
        await vi.advanceTimersByTimeAsync(12_000)
        expect(wrapper.text()).toContain('Waiting for api.example.com')
        expect(started).toHaveBeenCalledTimes(1)
        expect(cleared).not.toHaveBeenCalledWith(started.mock.results[0]?.value)

        await end(ctx)
        expect(hasButton(wrapper, 'Explaining…')).toBe(false)
        expect(hasButton(wrapper, 'Stop')).toBe(false)
        expect(button(wrapper, 'Explain').element.disabled).toBe(false)
        expect(button(wrapper, 'Show what will be sent').element.disabled).toBe(false)
        expect(wrapper.text()).not.toContain('Waiting for')
        expect(cleared).toHaveBeenCalledWith(started.mock.results[0]?.value)
      })

      it(`clears the reading of what is sent at once on ${name}, whatever the request does`, async () => {
        const previewed = vi.spyOn(api.ai, 'explainPreview').mockResolvedValue(notesOnly())
        const ctx = mountPanel()
        const { wrapper } = ctx
        await flushPromises()
        previewed.mockImplementationOnce(never)
        await button(wrapper, 'Show what will be sent').trigger('click')
        expect(hasButton(wrapper, 'Reading…')).toBe(true)

        await end(ctx)
        expect(hasButton(wrapper, 'Reading…')).toBe(false)
        expect(button(wrapper, 'Show what will be sent').element.disabled).toBe(false)
        expect(button(wrapper, 'Explain').element.disabled).toBe(false)
      })

      it(`takes the notices away on ${name}`, async () => {
        const stale = new ApiError(409, 'changed', [], 'stale_preview')
        stale.body = { error: 'changed', code: 'stale_preview', preview: preview({ hash: 'h2' }) }
        const asked = vi.spyOn(api.ai, 'explain').mockRejectedValueOnce(stale)
        const previewed = vi.spyOn(api.ai, 'explainPreview').mockResolvedValue(notesOnly())
        const ctx = mountPanel()
        const { wrapper } = ctx
        await flushPromises()
        previewed.mockRejectedValueOnce(new ApiError(409, 'off', [], 'ai_off'))
        await button(wrapper, 'Show what will be sent').trigger('click')
        await flushPromises()
        expect(wrapper.text()).toContain('The AI assistant is turned off.')
        await explain(wrapper)
        expect(wrapper.text()).toContain('What would be sent changed since you read it.')

        // A Stop on a request that never answers leaves its notice for when it is over.
        asked.mockImplementation(never)
        await button(wrapper, 'Explain').trigger('click')
        await button(wrapper, 'Stop').trigger('click')

        await end(ctx)
        expect(wrapper.text()).not.toContain('The AI assistant is turned off.')
        expect(wrapper.text()).not.toContain('What would be sent changed')
        expect(wrapper.text()).not.toContain('Stopped.')
        expect(hasButton(wrapper, 'Explaining…')).toBe(false)
      })
    }

    it('keeps a newer request waiting when an older one answers late', async () => {
      vi.useFakeTimers()
      const started = vi.spyOn(window, 'setInterval')
      const cleared = vi.spyOn(window, 'clearInterval')
      const answers: ((r: AiExplainReply) => void)[] = []
      vi.spyOn(api.ai, 'explain').mockImplementation(
        () => new Promise((resolve) => answers.push(resolve)),
      )
      const { wrapper, config } = mountPanel()
      await flushPromises()
      await button(wrapper, 'Explain').trigger('click')

      config.upsertRule({ ...rule({ id: 'r1', zone: 'lan' }), description: 'edited' })
      await flushPromises()
      expect(hasButton(wrapper, 'Explaining…')).toBe(false)
      await button(wrapper, 'Explain').trigger('click')
      expect(hasButton(wrapper, 'Explaining…')).toBe(true)
      expect(answers).toHaveLength(2)
      const second: unknown = started.mock.results[1]?.value

      answers[0]?.(explained({ summary: 'About the old draft.' }))
      await flushPromises()
      expect(hasButton(wrapper, 'Explaining…')).toBe(true)
      expect(cleared).not.toHaveBeenCalledWith(second)
      expect(box(wrapper).exists()).toBe(false)

      answers[1]?.(explained({ summary: 'About the new one.' }))
      await flushPromises()
      expect(hasButton(wrapper, 'Explaining…')).toBe(false)
      expect(box(wrapper).text()).toContain('About the new one.')
      expect(cleared).toHaveBeenCalledWith(second)
    })

    it('writes no read-out that answers after it was stopped', async () => {
      let answer: (r: AiPreviewReply) => void = () => {}
      const previewed = vi.spyOn(api.ai, 'explainPreview').mockResolvedValue(notesOnly())
      const ctx = mountPanel()
      await flushPromises()
      previewed.mockImplementationOnce(() => new Promise((resolve) => (answer = resolve)))
      await button(ctx.wrapper, 'Show what will be sent').trigger('click')
      await ctx.wrapper.setProps({ active: false })
      answer(preview())
      await flushPromises()
      expect(ctx.store.previewOf('rule', 'r1')).toBeNull()
    })
  })
})
