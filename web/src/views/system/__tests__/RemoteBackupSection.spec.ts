import { DOMWrapper, flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { ApiError, api } from '@/lib/api'
import type { CronStatus, Removed, RestoreResponse } from '@/lib/types.gen'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { useConfirmStore } from '@/stores/confirm'
import RemoteBackupSection from '@/views/system/RemoteBackupSection.vue'
import { configOf, draftOf, fixture, must, sessionOf } from '@/test/fixtures'

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual('@/lib/api')
  return {
    ApiError: actual.ApiError,
    api: {
      config: {
        remoteCopies: vi.fn(),
        restoreRemote: vi.fn(),
        deleteRemote: vi.fn(),
        deleteAllRemote: vi.fn(),
      },
      crons: { list: vi.fn(), run: vi.fn() },
      ai: { restore: vi.fn(), models: vi.fn(), settings: vi.fn() },
    },
  }
})

const remote = {
  enabled: true,
  endpoint: 'https://s3.us-west-004.example.com',
  bucket: 'router-backups',
  keyId: '0055abc',
  secret: 'not-a-real-key',
  passphrase: 'correct horse',
}

const config = (backup?: object) =>
  configOf({
    version: 3,
    system: {},
    zones: [],
    interfaces: [],
    rules: [],
    ...(backup ? { backup } : {}),
  })

const copies = [
  {
    key: 'ostiole/fw-20260920-030000.json.age',
    name: 'fw-20260920-030000.json.age',
    hostname: 'fw',
    takenAt: '2026-09-20T03:00:00Z',
    size: 21504,
  },
  {
    key: 'ostiole/fw-20260919-030000.json.age',
    name: 'fw-20260919-030000.json.age',
    hostname: 'fw',
    takenAt: '2026-09-19T03:00:00Z',
    size: 20480,
  },
]

/** Another router's copy in the same folder. */
const other = {
  key: 'ostiole/fw2-20260918-030000.json.age',
  name: 'fw2-20260918-030000.json.age',
  hostname: 'fw2',
  takenAt: '2026-09-18T03:00:00Z',
  size: 19456,
}

/** A button by its text. */
const button = (w: VueWrapper | DOMWrapper<Element>, text: string) =>
  must(w.findAll('button').find((b) => b.text() === text))

/** Mounts the section with the given block saved and in the draft. */
async function open(backup: object = { remote }, role = 'admin') {
  useAuthStore().user = sessionOf({ username: role, role })
  const store = useConfigStore()
  store.saved = config(backup)
  store.replaceDraft(config(backup))
  const wrapper = mount(RemoteBackupSection)
  await flushPromises()
  return { wrapper, store }
}

describe('RemoteBackupSection', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    vi.mocked(api.config.remoteCopies).mockResolvedValue({ enabled: true, copies })
    vi.mocked(api.crons.list).mockResolvedValue([
      fixture<CronStatus>({
        id: 'system:remote-backup',
        lastRun: '2026-09-20T03:00:00Z',
        lastOutput: 'uploaded ostiole/fw-20260920-030000.json.age (21.5 kB)',
      }),
    ])
    vi.mocked(api.crons.run).mockResolvedValue({ id: 'system:remote-backup' })
    vi.mocked(api.ai.settings).mockResolvedValue({
      enabled: false,
      ready: false,
      model: 'acme/model-a',
      host: 'api.example.com',
      keySet: false,
    })
  })

  it('shows what the draft holds', async () => {
    const { wrapper } = await open()
    expect(wrapper.get<HTMLInputElement>('#rb-endpoint').element.value).toBe(remote.endpoint)
    expect(wrapper.get<HTMLInputElement>('#rb-bucket').element.value).toBe('router-backups')
    expect(wrapper.get<HTMLInputElement>('#rb-enabled').element.checked).toBe(true)
    // An empty schedule shows the default rather than nothing.
    expect(wrapper.get<HTMLInputElement>('#rb-schedule').element.value).toBe('0 3 * * *')
  })

  // The bucket gets the account hashes, so where it is and how it is
  // locked are an admin's to say. An operator can still read the settings.
  it('keeps the settings from an operator', async () => {
    const { wrapper } = await open({ remote }, 'operator')
    expect(wrapper.get('#rb-enabled').attributes('disabled')).toBeDefined()
    expect(wrapper.text()).toContain('Only an admin can change this.')
    const fieldsets = wrapper.findAll('fieldset')
    expect(fieldsets).toHaveLength(2)
    for (const f of fieldsets) expect(f.attributes('disabled')).toBeDefined()
    expect(wrapper.get<HTMLInputElement>('#rb-endpoint').element.value).toBe(remote.endpoint)
  })

  it('writes a typed endpoint into the draft', async () => {
    const { wrapper, store } = await open()
    await wrapper.get('#rb-endpoint').setValue('https://s3.us-east-005.example.com')
    expect(must(must(draftOf(store).backup).remote).endpoint).toBe(
      'https://s3.us-east-005.example.com',
    )
    await wrapper.get('#rb-keep').setValue('3')
    expect(must(must(draftOf(store).backup).remote).keep).toBe(3)
  })

  // Checked every minute, and a scheduled run uploads only after a change.
  it('offers a copy of each change', async () => {
    const { wrapper, store } = await open()
    const preset = wrapper.get<HTMLSelectElement>('#rb-preset')
    expect(preset.text()).toContain('When the configuration changes')
    expect(wrapper.text()).not.toContain('Checked every minute.')
    await preset.setValue('* * * * *')
    expect(must(must(draftOf(store).backup).remote).schedule).toBe('* * * * *')
    expect(wrapper.get<HTMLInputElement>('#rb-schedule').element.value).toBe('* * * * *')
    expect(preset.element.value).toBe('* * * * *')
    expect(wrapper.text()).toContain('Checked every minute.')
  })

  it('lists the copies newest first with their sizes', async () => {
    const { wrapper } = await open()
    const rows = wrapper.findAll('tbody tr')
    expect(rows).toHaveLength(2)
    expect(must(rows[0]).text()).toContain('fw-20260920-030000.json.age')
    expect(must(rows[0]).text()).toContain('21.5 kB')
    expect(wrapper.text()).toContain('uploaded ostiole/fw-20260920-030000.json.age')
  })

  it('restores one copy and shows what it would change', async () => {
    vi.mocked(api.config.restoreRemote).mockResolvedValue(
      fixture<RestoreResponse>({
        summary: {
          hostname: 'fw',
          createdAt: '2026-09-20T03:00:00Z',
          zones: 2,
          interfaces: 2,
          rules: 3,
          aliases: 0,
          gateways: 1,
        },
        config: config(),
        changes: [],
      }),
    )
    const { wrapper } = await open()
    await must(wrapper.findAll('tbody tr')[0]).get('button').trigger('click')
    await flushPromises()
    expect(api.config.restoreRemote).toHaveBeenCalledWith('ostiole/fw-20260920-030000.json.age', '')
    expect(wrapper.get('[role="note"]').text()).toContain('What it would change')
  })

  // The AI assistant settings in a copy are restored from that copy, with the
  // passphrase that opened it, and never by loading the configuration.
  it('restores the AI assistant settings of the copy it read', async () => {
    vi.mocked(api.config.restoreRemote).mockResolvedValue(
      fixture<RestoreResponse>({
        summary: {
          hostname: 'fw',
          createdAt: '2026-09-20T03:00:00Z',
          zones: 2,
          interfaces: 2,
          rules: 3,
          aliases: 0,
          gateways: 1,
          ai: { enabled: true, model: 'acme/model-a', keySet: true },
        },
        config: config(),
        changes: [],
      }),
    )
    vi.mocked(api.ai.restore).mockResolvedValue({
      enabled: true,
      ready: true,
      model: 'acme/model-a',
      host: 'api.example.com',
    })
    vi.mocked(api.ai.models).mockResolvedValue({
      models: [],
      state: 'none',
      skipped: 0,
      truncated: false,
    })
    const { wrapper } = await open()
    await must(wrapper.findAll('tbody tr')[0]).get('button').trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('with a key')
    expect(api.ai.restore).not.toHaveBeenCalled()
    await button(wrapper, 'Restore AI assistant settings').trigger('click')
    await flushPromises()
    expect(api.ai.restore).toHaveBeenCalledWith({
      remote: 'ostiole/fw-20260920-030000.json.age',
      passphrase: '',
    })
    expect((wrapper.vm as unknown as { source: unknown }).source).toBeNull()
    expect(wrapper.find('[role="note"]').exists()).toBe(true)
  })

  describe('forgets the copy it read', () => {
    const summary = (ai?: { enabled: boolean; model: string; keySet: boolean }) => ({
      hostname: 'fw',
      createdAt: '2026-09-20T03:00:00Z',
      zones: 2,
      interfaces: 2,
      rules: 3,
      aliases: 0,
      gateways: 1,
      ...(ai ? { ai } : {}),
    })
    const held = { enabled: true, model: 'acme/model-a', keySet: true }

    async function readCopy(ai: typeof held | null = held, role = 'admin') {
      vi.mocked(api.config.restoreRemote).mockResolvedValue(
        fixture<RestoreResponse>({
          summary: summary(ai ?? undefined),
          config: config(),
          changes: [],
        }),
      )
      const { wrapper } = await open({ remote }, role)
      await must(wrapper.findAll('tbody tr')[0]).get('button').trigger('click')
      await flushPromises()
      const state = () => (wrapper.vm as unknown as { source: unknown }).source
      return { wrapper, state }
    }

    it('when the preview is cancelled', async () => {
      const { wrapper, state } = await readCopy()
      expect(state()).not.toBeNull()
      await button(wrapper, 'Cancel').trigger('click')
      expect(state()).toBeNull()
    })

    it('when it is loaded into the draft', async () => {
      const { wrapper, state } = await readCopy()
      expect(state()).not.toBeNull()
      await button(wrapper, 'Load into draft').trigger('click')
      await flushPromises()
      expect(state()).toBeNull()
    })

    it('at once when the copy holds no AI settings', async () => {
      const { wrapper, state } = await readCopy(null)
      expect(wrapper.get('[role="note"]').text()).toContain('What it would change')
      expect(state()).toBeNull()
    })

    it('at once for an operator, who cannot restore them', async () => {
      const { wrapper, state } = await readCopy(held, 'operator')
      expect(wrapper.get('[role="note"]').text()).toContain('What it would change')
      expect(state()).toBeNull()
    })
  })

  // An older copy may have been locked with another passphrase; that is
  // the one failure worth asking about rather than reporting.
  it('asks for a copy’s own passphrase when the configured one does not open it', async () => {
    vi.mocked(api.config.restoreRemote).mockRejectedValueOnce(
      new ApiError(400, 'the passphrase does not open this backup'),
    )
    const { wrapper } = await open()
    const row = () => must(wrapper.findAll('tbody tr')[0])
    await row().get('button').trigger('click')
    await flushPromises()
    const field = row().get('input[type="password"]')
    expect(field.attributes('aria-label')).toContain('fw-20260920-030000.json.age')

    vi.mocked(api.config.restoreRemote).mockResolvedValue(
      fixture<RestoreResponse>({
        summary: {
          hostname: 'fw',
          createdAt: '2026-09-20T03:00:00Z',
          zones: 2,
          interfaces: 2,
          rules: 3,
          aliases: 0,
          gateways: 1,
        },
        config: config(),
        changes: [],
      }),
    )
    await field.setValue('an older one')
    await row().get('button').trigger('click')
    await flushPromises()
    expect(api.config.restoreRemote).toHaveBeenLastCalledWith(
      'ostiole/fw-20260920-030000.json.age',
      'an older one',
    )
  })

  it('backs up now through the cron and reads the result back', async () => {
    const { wrapper } = await open()
    await must(wrapper.findAll('button').find((b) => b.text().includes('Back up now'))).trigger(
      'click',
    )
    await flushPromises()
    expect(api.crons.run).toHaveBeenCalledWith('system:remote-backup')
    expect(api.crons.list).toHaveBeenCalledTimes(2)
    expect(api.config.remoteCopies).toHaveBeenCalledTimes(2)
  })

  // The form stays, so the bucket can be filled in before it is switched
  // on; the status and the copies follow what is applied.
  it('shows the form but no bucket when the saved configuration has it off', async () => {
    const { wrapper } = await open({ remote: { ...remote, enabled: false } })
    expect(wrapper.get<HTMLInputElement>('#rb-bucket').element.value).toBe('router-backups')
    expect(wrapper.find('tbody').exists()).toBe(false)
    expect(wrapper.text()).not.toContain('Back up now')
    expect(api.crons.list).not.toHaveBeenCalled()
    expect(api.config.remoteCopies).not.toHaveBeenCalled()
  })

  it('deletes one copy after asking and reads the list again', async () => {
    const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
    vi.mocked(api.config.deleteRemote).mockResolvedValue({ copies: 1, versions: 1 })
    const { wrapper } = await open()
    const row = must(wrapper.findAll('tbody tr')[0])
    // Restore is still the row's first button.
    expect(row.get('button').text()).toBe('Restore')
    await button(row, 'Delete').trigger('click')
    await flushPromises()
    expect(ask).toHaveBeenCalledWith(
      expect.objectContaining({
        question: 'Delete copy fw-20260920-030000.json.age?',
        description: 'It cannot be restored after this.',
      }),
    )
    expect(api.config.deleteRemote).toHaveBeenCalledWith('ostiole/fw-20260920-030000.json.age')
    expect(api.config.remoteCopies).toHaveBeenCalledTimes(2)
  })

  it('sends nothing when the delete is not confirmed', async () => {
    vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(false)
    const { wrapper } = await open()
    await button(must(wrapper.findAll('tbody tr')[0]), 'Delete').trigger('click')
    await button(wrapper, 'Delete all').trigger('click')
    await flushPromises()
    expect(api.config.deleteRemote).not.toHaveBeenCalled()
    expect(api.config.deleteAllRemote).not.toHaveBeenCalled()
  })

  // The page sends the keys it shows: a copy uploaded since then stays.
  it('deletes all once the bucket is typed, sending every key it shows', async () => {
    const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
    vi.mocked(api.config.deleteAllRemote).mockResolvedValue({ copies: 2, versions: 2 })
    const { wrapper } = await open()
    await button(wrapper, 'Delete all').trigger('click')
    await flushPromises()
    expect(ask).toHaveBeenCalledWith(
      expect.objectContaining({
        question: 'Delete all 2 copies?',
        description: 'Hidden copies in the folder go too. None can be restored after this.',
        typed: 'router-backups',
        dependents: [],
      }),
    )
    expect(api.config.deleteAllRemote).toHaveBeenCalledWith(copies.map((c) => c.key))
    expect(api.config.remoteCopies).toHaveBeenCalledTimes(2)
  })

  it('asks about one copy as one', async () => {
    vi.mocked(api.config.remoteCopies).mockResolvedValue({
      enabled: true,
      copies: copies.slice(0, 1),
    })
    const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(false)
    const { wrapper } = await open()
    await button(wrapper, 'Delete all').trigger('click')
    expect(must(ask.mock.calls[0])[0].question).toBe('Delete 1 copy?')
  })

  it('spins the copy being deleted and holds every other Delete', async () => {
    vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
    let done: (removed: Removed) => void = () => undefined
    vi.mocked(api.config.deleteRemote).mockReturnValue(new Promise((resolve) => (done = resolve)))
    const { wrapper } = await open()
    const rows = () => wrapper.findAll('tbody tr')
    await button(must(rows()[0]), 'Delete').trigger('click')
    await flushPromises()
    expect(button(must(rows()[0]), 'Delete').attributes('aria-busy')).toBe('true')
    expect(button(must(rows()[1]), 'Delete').attributes('disabled')).toBeDefined()
    expect(button(wrapper, 'Delete all').attributes('disabled')).toBeDefined()

    done({ copies: 1, versions: 1 })
    await flushPromises()
    expect(button(must(rows()[1]), 'Delete').attributes('disabled')).toBeUndefined()
    expect(button(wrapper, 'Delete all').attributes('disabled')).toBeUndefined()
  })

  it('shows what the bucket refused and what is left', async () => {
    vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
    vi.mocked(api.config.deleteAllRemote).mockRejectedValue(
      new ApiError(502, 'the key may not delete versions'),
    )
    const { wrapper } = await open()
    await button(wrapper, 'Delete all').trigger('click')
    await flushPromises()
    expect(wrapper.get('.card-strip').text()).toContain('the key may not delete versions')
    expect(api.config.remoteCopies).toHaveBeenCalledTimes(2)
  })

  it('lets an operator delete a copy but not all of them', async () => {
    vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
    vi.mocked(api.config.deleteRemote).mockResolvedValue({ copies: 1, versions: 1 })
    const { wrapper } = await open({ remote }, 'operator')
    const all = button(wrapper, 'Delete all')
    expect(all.attributes('disabled')).toBeDefined()
    expect(all.attributes('title')).toBe('Only an admin can delete all copies.')
    await button(must(wrapper.findAll('tbody tr')[0]), 'Delete').trigger('click')
    await flushPromises()
    expect(api.config.deleteRemote).toHaveBeenCalledWith('ostiole/fw-20260920-030000.json.age')
  })

  it('names each router only when the folder holds more than one', async () => {
    const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(false)
    let { wrapper } = await open()
    expect(wrapper.text()).not.toContain('share this folder')
    wrapper.unmount()

    vi.mocked(api.config.remoteCopies).mockResolvedValue({
      enabled: true,
      copies: [...copies, other],
    })
    ;({ wrapper } = await open())
    expect(wrapper.get('.card-strip').text()).toContain('Copies from fw and fw2 share this folder.')
    await button(wrapper, 'Delete all').trigger('click')
    expect(ask).toHaveBeenCalledWith(
      expect.objectContaining({
        question: 'Delete all 3 copies?',
        dependents: ['fw, 2 copies', 'fw2, 1 copy'],
        dependentsLabel: 'Taken by',
      }),
    )
  })

  it('offers no Delete all without copies', async () => {
    vi.mocked(api.config.remoteCopies).mockResolvedValue({ enabled: true, copies: [] })
    const { wrapper } = await open()
    expect(wrapper.text()).toContain('No copies.')
    expect(wrapper.findAll('button').some((b) => b.text() === 'Delete all')).toBe(false)
  })

  // Filled in once, so a renamed router keeps its folder.
  it('gives an empty Prefix a folder for the router when the copies are switched on', async () => {
    for (const [hostname, want] of [
      ['fw', 'ostiole-fw/'],
      ['', 'ostiole-ostiole/'],
    ]) {
      setActivePinia(createPinia())
      const { wrapper, store } = await open({ remote: { ...remote, enabled: false } })
      draftOf(store).system.hostname = hostname
      await wrapper.get('#rb-enabled').setValue(true)
      expect(must(must(draftOf(store).backup).remote).prefix).toBe(want)
      wrapper.unmount()
    }
  })

  it('keeps a Prefix that is set', async () => {
    const { wrapper, store } = await open({
      remote: { ...remote, enabled: false, prefix: 'routers-fw/' },
    })
    draftOf(store).system.hostname = 'fw'
    await wrapper.get('#rb-enabled').setValue(true)
    expect(must(must(draftOf(store).backup).remote).prefix).toBe('routers-fw/')
  })

  // An empty Prefix on a router already copying is ostiole/, where its
  // copies are; switching off and on again in the draft keeps it there.
  it('leaves the folder of a router already copying', async () => {
    const { wrapper, store } = await open()
    draftOf(store).system.hostname = 'fw'
    await wrapper.get('#rb-enabled').setValue(false)
    await wrapper.get('#rb-enabled').setValue(true)
    expect(must(must(draftOf(store).backup).remote).prefix).toBeUndefined()
  })
})
