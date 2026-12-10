import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { api } from '@/lib/api'
import type { RestoreResponse } from '@/lib/types.gen'
import { useAuthStore } from '@/stores/auth'
import { emptyConfig, must, sessionOf } from '@/test/fixtures'
import BackupSection from '@/views/system/BackupSection.vue'

vi.mock('@/lib/api', () => ({
  api: {
    config: { restore: vi.fn(), backup: vi.fn() },
    ai: { restore: vi.fn(), models: vi.fn(), settings: vi.fn() },
  },
  ApiError: class ApiError extends Error {},
}))

const reply = (ai = true): RestoreResponse => ({
  summary: {
    createdAt: '2026-12-09T10:00:00Z',
    zones: 1,
    interfaces: 1,
    rules: 1,
    aliases: 0,
    gateways: 0,
    users: 0,
    ...(ai ? { ai: { enabled: true, model: 'acme/model-a', keySet: true } } : {}),
  },
  config: null,
  changes: [],
})

function open(role = 'admin') {
  useAuthStore().user = sessionOf({ username: 'u', role })
  return mount(BackupSection, { global: { stubs: { ChangeList: true } } })
}

async function choose(wrapper: ReturnType<typeof mount>, file: File) {
  const input = wrapper.get('input[type=file]')
  Object.defineProperty(input.element, 'files', { value: [file], configurable: true })
  await input.trigger('change')
  await flushPromises()
}

describe('BackupSection', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.resetAllMocks()
    vi.mocked(api.ai.models).mockResolvedValue({
      models: [],
      state: 'none',
      skipped: 0,
      truncated: false,
    })
    vi.mocked(api.ai.settings).mockResolvedValue({
      enabled: false,
      ready: false,
      model: 'acme/model-a',
      host: 'api.example.com',
      keySet: false,
    })
  })

  it('names the AI assistant key where it says what a file holds', () => {
    const text = open().text()
    expect(text).toContain(
      'Empty writes plain JSON anyone can read, the AI assistant key included.',
    )
    expect(text).toContain('and the AI assistant key is left out.')
  })

  it('restores the AI assistant settings from the file it just read, with its passphrase', async () => {
    vi.mocked(api.config.restore).mockResolvedValue(reply())
    vi.mocked(api.ai.restore).mockResolvedValue({
      enabled: true,
      ready: true,
      model: 'acme/model-a',
      host: 'api.example.com',
    })
    const wrapper = open()
    await wrapper.get('#bk-restore-passphrase').setValue('pw')
    const file = new File(['{}'], 'backup.json')
    await choose(wrapper, file)
    expect(api.config.restore).toHaveBeenCalledWith(file, 'pw')

    await wrapper.get('#bk-restore-passphrase').setValue('changed after')
    const button = must(
      wrapper.findAll('button').find((b) => b.text() === 'Restore AI assistant settings'),
    )
    await button.trigger('click')
    await flushPromises()
    expect(api.ai.restore).toHaveBeenCalledWith({ file, passphrase: 'pw' })
    expect(api.ai.restore).toHaveBeenCalledTimes(1)
  })

  it('empties the restore passphrase once the preview is open, and keeps what it sent', async () => {
    vi.mocked(api.config.restore).mockResolvedValue(reply())
    const wrapper = open()
    await wrapper.get('#bk-passphrase').setValue('for the download')
    await wrapper.get('#bk-restore-passphrase').setValue('pw')
    await choose(wrapper, new File(['{}'], 'backup.json'))
    expect(wrapper.text()).toContain('What it would change')
    expect(wrapper.get<HTMLInputElement>('#bk-restore-passphrase').element.value).toBe('')
    expect(wrapper.get<HTMLInputElement>('#bk-passphrase').element.value).toBe('for the download')
    expect((wrapper.vm as unknown as { chosen: { passphrase: string } }).chosen.passphrase).toBe(
      'pw',
    )
  })

  it('empties the download passphrase once the backup is downloaded', async () => {
    URL.createObjectURL = vi.fn(() => 'blob:backup')
    URL.revokeObjectURL = vi.fn()
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => undefined)
    vi.mocked(api.config.backup).mockResolvedValue({ blob: new Blob(['{}']), name: 'b.json' })
    const wrapper = open()
    await wrapper.get('#bk-passphrase').setValue('for the download')
    await must(wrapper.findAll('button').find((b) => b.text() === 'Download backup')).trigger(
      'click',
    )
    await flushPromises()
    expect(api.config.backup).toHaveBeenCalledWith(
      expect.objectContaining({ passphrase: 'for the download' }),
    )
    expect(wrapper.get<HTMLInputElement>('#bk-passphrase').element.value).toBe('')
  })

  it('drops the file and its passphrase once the AI settings are restored, keeping the preview', async () => {
    vi.mocked(api.config.restore).mockResolvedValue(reply())
    vi.mocked(api.ai.restore).mockResolvedValue({
      enabled: true,
      ready: true,
      model: 'acme/model-a',
      host: 'api.example.com',
    })
    const wrapper = open()
    await wrapper.get('#bk-restore-passphrase').setValue('pw')
    await choose(wrapper, new File(['{}'], 'backup.json'))
    await must(
      wrapper.findAll('button').find((b) => b.text() === 'Restore AI assistant settings'),
    ).trigger('click')
    await flushPromises()
    expect((wrapper.vm as unknown as { chosen: unknown }).chosen).toBeNull()
    expect(wrapper.text()).toContain('What it would change')
  })

  describe('keeps the file and its passphrase only while the AI settings can be restored from it', () => {
    const chosen = (w: ReturnType<typeof mount>) => (w.vm as unknown as { chosen: unknown }).chosen

    it('for an admin and a backup that holds them', async () => {
      vi.mocked(api.config.restore).mockResolvedValue(reply())
      const wrapper = open()
      await wrapper.get('#bk-restore-passphrase').setValue('pw')
      await choose(wrapper, new File(['{}'], 'backup.json'))
      expect(chosen(wrapper)).not.toBeNull()
    })

    it('not for a backup that holds none', async () => {
      vi.mocked(api.config.restore).mockResolvedValue(reply(false))
      const wrapper = open()
      await wrapper.get('#bk-restore-passphrase').setValue('pw')
      await choose(wrapper, new File(['{}'], 'backup.json'))
      expect(wrapper.text()).toContain('What it would change')
      expect(chosen(wrapper)).toBeNull()
    })

    it('not for an operator', async () => {
      vi.mocked(api.config.restore).mockResolvedValue(reply())
      const wrapper = open('operator')
      await wrapper.get('#bk-restore-passphrase').setValue('pw')
      await choose(wrapper, new File(['{}'], 'backup.json'))
      expect(wrapper.text()).toContain('What it would change')
      expect(chosen(wrapper)).toBeNull()
    })
  })

  it('keeps the passphrase typed for a file that could not be read, to try again', async () => {
    vi.mocked(api.config.restore).mockRejectedValue(new Error('the passphrase does not open it'))
    const wrapper = open()
    await wrapper.get('#bk-restore-passphrase').setValue('pw')
    await choose(wrapper, new File(['{}'], 'backup.json'))
    expect(wrapper.get<HTMLInputElement>('#bk-restore-passphrase').element.value).toBe('pw')
  })

  describe('forgets the file and its passphrase', () => {
    const held = (w: ReturnType<typeof mount>) =>
      w.vm as unknown as { chosen: unknown; restorePassphrase: string }

    async function readFile() {
      vi.mocked(api.config.restore).mockResolvedValue({ ...reply(), config: emptyConfig() })
      const wrapper = open()
      await wrapper.get('#bk-restore-passphrase').setValue('pw')
      await choose(wrapper, new File(['{}'], 'backup.json'))
      expect(held(wrapper).chosen).not.toBeNull()
      return wrapper
    }

    const press = (w: ReturnType<typeof mount>, label: string) =>
      must(w.findAll('button').find((b) => b.text() === label)).trigger('click')

    it('when the preview is cancelled', async () => {
      const wrapper = await readFile()
      await press(wrapper, 'Cancel')
      expect(held(wrapper).chosen).toBeNull()
      expect(held(wrapper).restorePassphrase).toBe('')
      expect(wrapper.get<HTMLInputElement>('#bk-restore-passphrase').element.value).toBe('')
      expect(wrapper.text()).not.toContain('This backup also holds')
    })

    it('when it is loaded into the draft', async () => {
      const wrapper = await readFile()
      await press(wrapper, 'Load into draft')
      await flushPromises()
      expect(held(wrapper).chosen).toBeNull()
      expect(held(wrapper).restorePassphrase).toBe('')
    })
  })

  it('loading the configuration never restores the settings', async () => {
    vi.mocked(api.config.restore).mockResolvedValue(reply())
    const wrapper = open()
    await choose(wrapper, new File(['{}'], 'backup.json'))
    expect(wrapper.text()).toContain('This backup also holds AI assistant settings: on')
    expect(api.ai.restore).not.toHaveBeenCalled()
  })

  it('shows an operator the line and no button', async () => {
    vi.mocked(api.config.restore).mockResolvedValue(reply())
    const wrapper = open('operator')
    await choose(wrapper, new File(['{}'], 'backup.json'))
    expect(wrapper.text()).toContain('that an admin can restore')
    expect(
      wrapper.findAll('button').some((b) => b.text() === 'Restore AI assistant settings'),
    ).toBe(false)
  })
})
