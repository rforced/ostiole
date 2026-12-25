import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { api } from '@/lib/api'
import type { AISummary, AiSettingsReply, RestoreResponse } from '@/lib/types.gen'
import { useAuthStore } from '@/stores/auth'
import { useConfirmStore } from '@/stores/confirm'
import { must, sessionOf } from '@/test/fixtures'
import RestorePreview from '@/views/system/RestorePreview.vue'

vi.mock('@/lib/api', () => ({
  api: { ai: { restore: vi.fn(), models: vi.fn(), settings: vi.fn() } },
  ApiError: class ApiError extends Error {},
}))

const pendingOf = (ai?: AISummary): RestoreResponse => ({
  summary: {
    createdAt: '2026-12-09T10:00:00Z',
    zones: 2,
    interfaces: 2,
    rules: 4,
    aliases: 1,
    gateways: 0,
    users: 0,
    ...(ai ? { ai } : {}),
  },
  config: null,
  changes: [],
})

const file = new File(['{}'], 'backup.json')
const held: AISummary = {
  enabled: true,
  host: 'api.example.com',
  model: 'acme/model-a',
  keySet: true,
}
const written = (over: Partial<AiSettingsReply> = {}): AiSettingsReply => ({
  enabled: true,
  ready: true,
  model: 'acme/model-a',
  host: 'api.example.com',
  ...over,
})

function open(role: string, pending: RestoreResponse, source: object | null = { file }) {
  useAuthStore().user = sessionOf({ username: 'u', role })
  return mount(RestorePreview, { props: { pending, aiSource: source as never } })
}

const restoreButton = (w: ReturnType<typeof mount>) =>
  w.findAll('button').find((b) => b.text() === 'Restore AI assistant settings')

describe('RestorePreview AI assistant settings', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.resetAllMocks()
    vi.mocked(api.ai.models).mockResolvedValue({
      models: [],
      state: 'none',
      skipped: 0,
      truncated: false,
    })
    vi.mocked(api.ai.settings).mockResolvedValue(written({ keySet: false }))
  })

  it('says nothing for a backup without them', () => {
    const w = open('admin', pendingOf())
    expect(w.text()).not.toContain('AI assistant')
    expect(restoreButton(w)).toBeUndefined()
  })

  it('tells an admin what the backup holds and what restoring does, before it is pressed', () => {
    let w = open('admin', pendingOf(held))
    expect(w.text()).toContain(
      'This backup also holds AI assistant settings: on, acme/model-a at api.example.com, with a key.',
    )
    expect(w.text()).toContain('Saves at once, turned on, and is not part of the draft.')
    expect(restoreButton(w)).toBeTruthy()

    w = open(
      'admin',
      pendingOf({ enabled: false, host: 'api.example.com', model: 'acme/model-a', keySet: false }),
    )
    expect(w.text()).toContain('off, acme/model-a at api.example.com, without a key.')
    expect(w.text()).toContain('Saves at once, turned off, and is not part of the draft.')

    w = open('admin', pendingOf({ enabled: false, host: 'api.example.com', keySet: false }))
    expect(w.text()).toContain('off, api.example.com, without a key.')
  })

  it('names the status report switch when the backup has it on, and not when it is off', () => {
    let w = open('admin', pendingOf({ ...held, report: true }))
    expect(w.text()).toContain(
      'This backup also holds AI assistant settings: on, acme/model-a at api.example.com, with a key, with status report summaries on.',
    )
    w = open('admin', pendingOf({ ...held, report: false }))
    expect(w.text()).not.toContain('status report')
    w = open('admin', pendingOf(held))
    expect(w.text()).not.toContain('status report')
  })

  // A switch kept while the assistant is off is stored, and does nothing until the assistant is on.
  it('says a report switch held by a backup with the assistant off takes effect only once it is on', () => {
    const w = open('admin', pendingOf({ ...held, enabled: false, report: true }))
    expect(w.text()).toContain(
      'off, acme/model-a at api.example.com, with a key, with the status report summaries switch on, which takes effect only while the assistant is on.',
    )
    expect(w.text()).not.toContain('with status report summaries on')
  })

  it('names the firewall log lines switch alone and alongside status report summaries', () => {
    let w = open('admin', pendingOf({ ...held, sendLogs: true }))
    expect(w.text()).toContain(
      'This backup also holds AI assistant settings: on, acme/model-a at api.example.com, with a key, with firewall log lines on.',
    )
    expect(w.text()).not.toContain('status report')

    w = open('admin', pendingOf({ ...held, enabled: false, sendLogs: true }))
    expect(w.text()).toContain(
      'off, acme/model-a at api.example.com, with a key, with the firewall log lines switch on, which takes effect only while the assistant is on.',
    )

    w = open('admin', pendingOf({ ...held, report: true, sendLogs: true }))
    expect(w.text()).toContain('with status report summaries and firewall log lines on.')

    w = open('admin', pendingOf({ ...held, enabled: false, report: true, sendLogs: true }))
    expect(w.text()).toContain(
      'with the status report summaries and firewall log lines switches on, which take effect only while the assistant is on.',
    )

    w = open('admin', pendingOf({ ...held, logAnalysis: true }))
    expect(w.text()).toContain('with log analysis on.')

    w = open('admin', pendingOf({ ...held, report: true, sendLogs: true, logAnalysis: true }))
    expect(w.text()).toContain(
      'with status report summaries, firewall log lines and log analysis on.',
    )
  })

  it('restores from the file already chosen, then says it is done', async () => {
    vi.mocked(api.ai.restore).mockResolvedValue(written())
    const source = { file, passphrase: 'pw' }
    const w = open('admin', pendingOf(held), source)
    await must(restoreButton(w)).trigger('click')
    await flushPromises()
    expect(api.ai.restore).toHaveBeenCalledWith(source)
    expect(w.get('[role=status]').text()).toBe('AI assistant settings restored.')
    expect(restoreButton(w)).toBeUndefined()
  })

  it('lets its parent drop the source once the settings are restored, and not before or on a failure', async () => {
    vi.mocked(api.ai.restore).mockRejectedValueOnce(new Error('no'))
    const w = open('admin', pendingOf(held))
    expect(w.emitted('release')).toBeUndefined()
    await must(restoreButton(w)).trigger('click')
    await flushPromises()
    expect(w.emitted('release')).toBeUndefined()

    vi.mocked(api.ai.restore).mockResolvedValue(written())
    await must(restoreButton(w)).trigger('click')
    await flushPromises()
    expect(w.emitted('release')).toHaveLength(1)
  })

  it.each([
    ['a backup with no AI settings', 'admin', pendingOf()],
    [
      'settings that cannot be read',
      'admin',
      pendingOf({ enabled: false, keySet: false, invalid: true }),
    ],
    ['an operator', 'operator', pendingOf(held)],
    ['a viewer', 'viewer', pendingOf(held)],
  ])('lets its parent drop the source at once for %s', (_, role, pending) => {
    const w = open(role, pending)
    expect(w.emitted('release')).toHaveLength(1)
  })

  it('restores from a copy in the bucket the same way', async () => {
    vi.mocked(api.ai.restore).mockResolvedValue(written())
    const source = { remote: 'copy-1' }
    const w = open('admin', pendingOf(held), source)
    await must(restoreButton(w)).trigger('click')
    await flushPromises()
    expect(api.ai.restore).toHaveBeenCalledWith(source)
  })

  describe('over a saved endpoint', () => {
    const ENDPOINT = 'https://llm.example.net/v1'
    const saved = (over: Partial<AiSettingsReply> = {}) =>
      vi.mocked(api.ai.settings).mockResolvedValue(written({ endpoint: ENDPOINT, ...over }))
    const asked = async (held: AISummary) => {
      const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
      vi.mocked(api.ai.restore).mockResolvedValue(written())
      const w = open('admin', pendingOf(held))
      await must(restoreButton(w)).trigger('click')
      await flushPromises()
      return { ask, w }
    }
    const described = (ask: { mock: { calls: unknown[][] } }) =>
      (ask.mock.calls[0]?.[0] as { description: string }).description

    it('asks first, and says the key is replaced when both hold one', async () => {
      saved({ keySet: true })
      const { ask, w } = await asked(held)
      expect(ask).toHaveBeenCalledTimes(1)
      expect(ask).toHaveBeenCalledWith(
        expect.objectContaining({
          question: 'Replace the AI assistant settings?',
          confirmLabel: 'Restore',
        }),
      )
      expect(described(ask)).toContain('The key saved now is replaced by the one in this backup.')
      expect(described(ask)).toContain('The endpoint and model are replaced too.')
      expect(api.ai.restore).toHaveBeenCalledTimes(1)
      expect(w.get('[role=status]').text()).toBe('AI assistant settings restored.')
    })

    it('says the key is removed when the backup holds none', async () => {
      saved({ keySet: true })
      const { ask } = await asked({ enabled: false, model: 'acme/model-a', keySet: false })
      expect(described(ask)).toContain(
        'The key saved now is removed, because this backup holds none.',
      )
    })

    it('asks over an endpoint that has no key, and says the backup brings one', async () => {
      saved({ keySet: false })
      const { ask } = await asked(held)
      expect(ask).toHaveBeenCalledTimes(1)
      expect(described(ask)).toContain("This backup's key is saved.")
      expect(described(ask)).not.toContain('The key saved now')
    })

    it('asks over an endpoint that has no key when the backup holds none either', async () => {
      saved({ keySet: false })
      const { ask } = await asked({ enabled: true, model: 'acme/model-a', keySet: false })
      expect(ask).toHaveBeenCalledTimes(1)
      expect(described(ask)).toBe('The endpoint and model are replaced. The assistant turns on.')
    })

    it('says the status report summaries turn on with the assistant when the backup has them on', async () => {
      saved({ keySet: true })
      const { ask } = await asked({ ...held, report: true })
      expect(described(ask)).toContain(
        'The assistant turns on. Status report summaries turn on with it.',
      )
    })

    it('does not say the summaries turn on when the backup turns the assistant off', async () => {
      saved({ keySet: true })
      const { ask } = await asked({ ...held, enabled: false, report: true })
      const text = described(ask)
      expect(text).toContain(
        'The assistant turns off. The status report summaries switch is restored on and takes effect only while the assistant is on.',
      )
      expect(text).not.toContain('Status report summaries turn on')
    })

    it('says nothing of summaries when the backup has them off', async () => {
      saved({ keySet: true })
      const { ask } = await asked(held)
      expect(described(ask)).not.toContain('Status report summaries')
      expect(described(ask)).not.toContain('firewall log lines')
    })

    it.each([
      [
        'logs alone, assistant on',
        { ...held, sendLogs: true },
        'The assistant turns on. Sending firewall log lines turns on with it.',
      ],
      [
        'logs alone, assistant off',
        { ...held, enabled: false, sendLogs: true },
        'The assistant turns off. The sending firewall log lines switch is restored on and takes effect only while the assistant is on.',
      ],
      [
        'both switches, assistant on',
        { ...held, report: true, sendLogs: true },
        'The assistant turns on. Status report summaries and sending firewall log lines turn on with it.',
      ],
      [
        'both switches, assistant off',
        { ...held, enabled: false, report: true, sendLogs: true },
        'The assistant turns off. The status report summaries and sending firewall log lines switches are restored on and take effect only while the assistant is on.',
      ],
      [
        'log analysis alone, assistant on',
        { ...held, logAnalysis: true },
        'The assistant turns on. Log analysis turns on with it.',
      ],
      [
        'log analysis alone, assistant off',
        { ...held, enabled: false, logAnalysis: true },
        'The assistant turns off. The log analysis switch is restored on and takes effect only while the assistant is on.',
      ],
      [
        'all three switches, assistant on',
        { ...held, report: true, sendLogs: true, logAnalysis: true },
        'The assistant turns on. Status report summaries, sending firewall log lines and log analysis turn on with it.',
      ],
    ])(
      'names sending firewall log lines in the overwrite confirm (%s)',
      async (_, summary, want) => {
        saved({ keySet: true })
        const { ask } = await asked(summary)
        expect(described(ask)).toContain(want)
      },
    )

    it('writes nothing when the confirm is declined', async () => {
      saved({ keySet: true })
      vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(false)
      const w = open('admin', pendingOf(held))
      await must(restoreButton(w)).trigger('click')
      await flushPromises()
      expect(api.ai.restore).not.toHaveBeenCalled()
      expect(w.find('[role=status]').exists()).toBe(false)
      expect(restoreButton(w)).toBeTruthy()
    })

    it('asks over a settings file that could not be read, and says it is replaced', async () => {
      vi.mocked(api.ai.settings).mockResolvedValue(written({ endpoint: '', damaged: true }))
      const { ask } = await asked(held)
      expect(ask).toHaveBeenCalledTimes(1)
      expect(ask).toHaveBeenCalledWith(
        expect.objectContaining({
          question: 'Replace the AI assistant settings?',
          description:
            "The settings file could not be read. This restore replaces it. This backup's key is saved. The assistant turns on.",
        }),
      )
      expect(api.ai.restore).toHaveBeenCalledTimes(1)
    })

    it('does not ask when nothing is set up', async () => {
      const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
      vi.mocked(api.ai.restore).mockResolvedValue(written())
      const w = open('admin', pendingOf(held))
      await must(restoreButton(w)).trigger('click')
      await flushPromises()
      expect(ask).not.toHaveBeenCalled()
      expect(api.ai.restore).toHaveBeenCalledTimes(1)
    })

    it('writes nothing when the saved settings cannot be read', async () => {
      vi.mocked(api.ai.settings).mockRejectedValue(new Error('could not read'))
      const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
      const w = open('admin', pendingOf(held))
      await must(restoreButton(w)).trigger('click')
      await flushPromises()
      expect(ask).not.toHaveBeenCalled()
      expect(api.ai.restore).not.toHaveBeenCalled()
      expect(w.get('[role=alert]').text()).toContain('could not read')
    })
  })

  it('shows why a restore failed and leaves the button', async () => {
    vi.mocked(api.ai.restore).mockRejectedValue(
      new Error('this backup holds no AI assistant settings'),
    )
    const w = open('admin', pendingOf(held))
    await must(restoreButton(w)).trigger('click')
    await flushPromises()
    expect(w.get('[role=alert]').text()).toContain('holds no AI assistant settings')
    expect(restoreButton(w)).toBeTruthy()
  })

  it('offers no button for settings that cannot be read', () => {
    const w = open('admin', pendingOf({ enabled: false, keySet: false, invalid: true }))
    expect(w.text()).toContain('The AI assistant settings in this backup cannot be read.')
    expect(restoreButton(w)).toBeUndefined()
  })

  it('gives an operator one plain line and no button', () => {
    const w = open('operator', pendingOf(held))
    expect(w.text()).toContain(
      'This backup also holds AI assistant settings that an admin can restore.',
    )
    expect(w.text()).not.toContain('acme/model-a')
    expect(restoreButton(w)).toBeUndefined()
  })

  it('shows a viewer nothing of them', () => {
    const w = open('viewer', pendingOf(held))
    expect(w.text()).not.toContain('AI assistant')
  })

  it('has no button where it does not know the backup', () => {
    const w = open('admin', pendingOf(held), null)
    expect(w.text()).toContain('with a key')
    expect(restoreButton(w)).toBeUndefined()
  })

  it('forgets a finished restore when another backup is looked at', async () => {
    vi.mocked(api.ai.restore).mockResolvedValue(written())
    const w = open('admin', pendingOf(held))
    await must(restoreButton(w)).trigger('click')
    await flushPromises()
    await w.setProps({ pending: pendingOf(held) })
    expect(restoreButton(w)).toBeTruthy()
  })

  it('still loads the configuration into the draft without touching the settings', async () => {
    const w = open('admin', pendingOf(held))
    await w
      .findAll('button')
      .find((b) => b.text() === 'Load into draft')
      ?.trigger('click')
    expect(w.emitted('load')).toHaveLength(1)
    expect(api.ai.restore).not.toHaveBeenCalled()
  })
})

describe('RestorePreview redacted backup', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
  })

  const redactedOf = (blanked?: string[]): RestoreResponse => ({
    ...pendingOf(),
    summary: {
      ...pendingOf().summary,
      redacted: true,
      ...(blanked ? { blanked } : {}),
    },
  })

  const paths = (n: number, prefix = 'job') =>
    Array.from({ length: n }, (_, i) => `crons[${prefix}-${i + 1}].args[1]`)

  it('lists blanked paths cut at 12 and reveals the rest on click', async () => {
    const w = open('admin', redactedOf(paths(15)))
    expect(w.text()).toContain(
      'Secrets were left out of this backup. Fill these in again before you apply the draft:',
    )
    expect(w.text()).not.toContain('The draft needs them before it applies.')
    expect(w.text()).toContain('crons[job-1].args[1]')
    expect(w.text()).toContain('crons[job-12].args[1]')
    expect(w.text()).not.toContain('crons[job-13].args[1]')
    expect(w.findAll('li')[0]?.text()).toBe('crons[job-1].args[1]')

    const more = w.findAll('button').find((b) => b.text() === 'Show 3 more')
    expect(more).toBeTruthy()
    await must(more).trigger('click')

    expect(w.text()).toContain('crons[job-13].args[1]')
    expect(w.text()).toContain('crons[job-15].args[1]')
    expect(w.findAll('button').find((b) => b.text() === 'Show 3 more')).toBeUndefined()
  })

  it('says when cron jobs were turned off', () => {
    const off = 'Cron jobs that need them are turned off until you turn them back on.'
    expect(open('admin', redactedOf(paths(2))).text()).not.toContain(off)
    expect(open('admin', redactedOf([...paths(1), 'crons[job-1].enabled'])).text()).toContain(off)
  })

  it('keeps the older sentence when there is no blanked list', () => {
    for (const pending of [redactedOf(), redactedOf([])]) {
      const w = open('admin', pending)
      expect(w.text()).toContain(
        'Secrets were left out of this backup. The draft needs them before it applies.',
      )
      expect(w.text()).not.toContain('Fill these in again')
    }
  })

  it('resets the expanded blanked list when pending switches', async () => {
    const w = open('admin', redactedOf(paths(15)))
    const more = w.findAll('button').find((b) => b.text() === 'Show 3 more')
    await must(more).trigger('click')
    expect(w.text()).toContain('crons[job-15].args[1]')

    await w.setProps({ pending: redactedOf(paths(14, 'next')) })
    expect(w.text()).toContain('crons[next-12].args[1]')
    expect(w.text()).not.toContain('crons[next-13].args[1]')
    expect(w.findAll('button').find((b) => b.text() === 'Show 2 more')).toBeTruthy()
  })
})
