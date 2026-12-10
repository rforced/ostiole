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
const held: AISummary = { enabled: true, model: 'acme/model-a', keySet: true }
const written = (over: Partial<AiSettingsReply> = {}): AiSettingsReply => ({
  enabled: true,
  ready: true,
  model: 'acme/model-a',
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
    vi.mocked(api.ai.models).mockResolvedValue({ models: [] })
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
      'This backup also holds AI assistant settings: on, acme/model-a, with a key.',
    )
    expect(w.text()).toContain('Saves at once, turned on, and is not part of the draft.')
    expect(restoreButton(w)).toBeTruthy()

    w = open('admin', pendingOf({ enabled: false, model: 'acme/model-a', keySet: false }))
    expect(w.text()).toContain('off, acme/model-a, without a key.')
    expect(w.text()).toContain('Saves at once, turned off, and is not part of the draft.')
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

  describe('over a saved key', () => {
    const saved = () => vi.mocked(api.ai.settings).mockResolvedValue(written({ keySet: true }))

    it('asks first, and says the key is replaced when the backup holds one', async () => {
      saved()
      const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
      vi.mocked(api.ai.restore).mockResolvedValue(written())
      const w = open('admin', pendingOf(held))
      await must(restoreButton(w)).trigger('click')
      await flushPromises()
      expect(ask).toHaveBeenCalledTimes(1)
      expect(ask).toHaveBeenCalledWith(
        expect.objectContaining({
          confirmLabel: 'Restore',
          description: expect.stringContaining('replaced') as string,
        }),
      )
      expect(api.ai.restore).toHaveBeenCalledTimes(1)
      expect(w.get('[role=status]').text()).toBe('AI assistant settings restored.')
    })

    it('says the key is removed when the backup holds none', async () => {
      saved()
      const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
      vi.mocked(api.ai.restore).mockResolvedValue(written({ keySet: false }))
      const w = open('admin', pendingOf({ enabled: false, model: 'acme/model-a', keySet: false }))
      await must(restoreButton(w)).trigger('click')
      await flushPromises()
      expect(ask).toHaveBeenCalledWith(
        expect.objectContaining({ description: expect.stringContaining('removed') as string }),
      )
    })

    it('writes nothing when the confirm is declined', async () => {
      saved()
      vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(false)
      const w = open('admin', pendingOf(held))
      await must(restoreButton(w)).trigger('click')
      await flushPromises()
      expect(api.ai.restore).not.toHaveBeenCalled()
      expect(w.find('[role=status]').exists()).toBe(false)
      expect(restoreButton(w)).toBeTruthy()
    })

    it('does not ask when no key is saved', async () => {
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
