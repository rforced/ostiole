import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { api } from '@/lib/api'
import type { AiModelsReply, AiSettingsReply } from '@/lib/types.gen'
import { useAuthStore } from '@/stores/auth'
import { useConfirmStore } from '@/stores/confirm'
import { must, sessionOf } from '@/test/fixtures'
import AiAssistantSection from '@/views/system/AiAssistantSection.vue'

vi.mock('@/lib/api', () => ({
  api: {
    ai: {
      settings: vi.fn(),
      saveSettings: vi.fn(),
      testKey: vi.fn(),
      models: vi.fn(),
      refreshModels: vi.fn(),
    },
  },
  ApiError: class ApiError extends Error {},
}))

const DEFAULT = 'acme/model-a'
const OTHER = 'acme/model-b'

const settings = (over: Partial<AiSettingsReply> = {}): AiSettingsReply => ({
  enabled: false,
  ready: false,
  model: DEFAULT,
  keySet: false,
  modelState: 'unknown',
  ...over,
})

const loaded: AiModelsReply = {
  models: [
    { id: DEFAULT, inPerM: 0.2, outPerM: 0.6, context: 64000, reasoning: true, default: true },
    { id: OTHER, inPerM: 1, outPerM: 3.5, context: 32000, reasoning: false, default: false },
  ],
  fetchedAt: '2026-12-09T10:00:00Z',
}

async function open(s: AiSettingsReply = settings(), models: AiModelsReply = { models: [] }) {
  useAuthStore().user = sessionOf({ username: 'root', role: 'admin' })
  vi.mocked(api.ai.settings).mockResolvedValue(s)
  vi.mocked(api.ai.models).mockResolvedValue(models)
  const wrapper = mount(AiAssistantSection)
  await flushPromises()
  return wrapper
}

const button = (wrapper: ReturnType<typeof mount>, label: string) =>
  must(wrapper.findAll('button').find((b) => b.text() === label))
const field = (wrapper: ReturnType<typeof mount>, id: string) =>
  wrapper.get<HTMLInputElement>(`#${id}`)

describe('AiAssistantSection', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.resetAllMocks()
  })

  // Opening the card is a read of this router's files and cache.
  it('reads the settings and the cached models and calls nothing else', async () => {
    await open()
    expect(api.ai.settings).toHaveBeenCalledTimes(1)
    expect(api.ai.models).toHaveBeenCalledTimes(1)
    expect(api.ai.refreshModels).not.toHaveBeenCalled()
    expect(api.ai.testKey).not.toHaveBeenCalled()
    expect(api.ai.saveSettings).not.toHaveBeenCalled()
  })

  it('says what a question sends and where the settings are kept', async () => {
    const wrapper = await open()
    const text = wrapper.text()
    expect(text).toContain('each question is sent to DeepInfra')
    expect(text).toContain('DeepInfra sees this router')
    expect(text).toContain('save at once, outside Apply and History')
    expect(text).toContain('Turning the assistant on checks the key and the model with DeepInfra.')
    expect(text).toContain('only common English words, firewall terms and product names are sent')
    expect(text).toContain('Every other word is replaced with a stand-in')
    expect(text).toContain('any word that is part of a name on this router')
    expect(text).toContain('Questions in other languages are mostly withheld and get poor answers.')
    expect(text).not.toContain('go as typed')
    expect(text).not.toContain(';')
    expect(text).toContain('holds the key')
  })

  it('says once, beside the key, that older backups keep a removed key', async () => {
    const wrapper = await open(settings({ keySet: true }))
    expect(wrapper.text().match(/older backups/gi)).toHaveLength(1)
    expect(wrapper.text()).toContain('holds the key.')
  })

  it('offers the saved model alone, with no prices, until the list is loaded', async () => {
    const wrapper = await open(settings({ keySet: true }))
    const select = wrapper.get<HTMLSelectElement>('#ai-model')
    expect(select.findAll('option').map((o) => o.text())).toEqual([DEFAULT])
    expect(select.element.disabled).toBe(true)
    expect(wrapper.text()).toContain('Models are not loaded.')
    expect(wrapper.text()).not.toContain('per million tokens')
  })

  it('has no Load models without a key, and says why', async () => {
    const wrapper = await open()
    expect(button(wrapper, 'Load models').element.disabled).toBe(true)
    expect(wrapper.text()).toContain('Save a key first.')
  })

  it('loads the models only when asked, then lists them with prices', async () => {
    const wrapper = await open(settings({ keySet: true }))
    const load = button(wrapper, 'Load models')
    expect(load.element.disabled).toBe(false)
    expect(wrapper.text()).toContain(
      "Asks DeepInfra for its model list. DeepInfra sees this router's public address.",
    )
    vi.mocked(api.ai.refreshModels).mockResolvedValue(loaded)
    vi.mocked(api.ai.settings).mockResolvedValue(
      settings({ keySet: true, modelState: 'ok', inPerM: 0.2, outPerM: 0.6 }),
    )
    await load.trigger('click')
    await flushPromises()
    expect(api.ai.refreshModels).toHaveBeenCalledTimes(1)
    const select = wrapper.get<HTMLSelectElement>('#ai-model')
    expect(select.element.disabled).toBe(false)
    expect(select.findAll('option').map((o) => o.text())).toEqual([
      `${DEFAULT} (default) · $0.20 in, $0.60 out per million tokens`,
      `${OTHER} · $1.00 in, $3.50 out per million tokens`,
    ])
    expect(wrapper.text()).toContain('Loaded ')
    expect(wrapper.text()).not.toContain('Models are not loaded.')
  })

  it('shows the price of the saved model from the cache, and says when it is refused', async () => {
    let wrapper = await open(
      settings({ keySet: true, modelState: 'ok', inPerM: 0.2, outPerM: 0.6 }),
    )
    expect(wrapper.text()).toContain('$0.20 in, $0.60 out per million tokens.')
    wrapper = await open(settings({ keySet: true, modelState: 'notZdr' }))
    expect(wrapper.get('[role=alert]').text()).toContain('zero-retention promise')
    wrapper = await open(settings({ keySet: true, modelState: 'deprecated' }))
    expect(wrapper.get('[role=alert]').text()).toContain('no longer offers this model')
  })

  it('never shows a saved key', async () => {
    const wrapper = await open(settings({ keySet: true, enabled: true, ready: true }))
    const key = field(wrapper, 'ai-key')
    expect(key.element.value).toBe('A key is saved')
    expect(key.element.readOnly).toBe(true)
    expect(button(wrapper, 'Replace')).toBeTruthy()
    expect(button(wrapper, 'Remove key')).toBeTruthy()
    expect(wrapper.text()).toContain(
      'Removing it does not revoke the key at DeepInfra. Older backups, remote and local, still hold it.',
    )
  })

  it('replaces a key by typing a new one, and can keep the old', async () => {
    const wrapper = await open(settings({ keySet: true }))
    await button(wrapper, 'Replace').trigger('click')
    const key = field(wrapper, 'ai-key')
    expect(key.element.readOnly).toBe(false)
    expect(key.element.value).toBe('')
    expect(key.attributes('type')).toBe('password')
    await key.setValue('new-key')
    await button(wrapper, 'Keep the saved key').trigger('click')
    expect(field(wrapper, 'ai-key').element.value).toBe('A key is saved')
    await button(wrapper, 'Replace').trigger('click')
    expect(field(wrapper, 'ai-key').element.value).toBe('')
  })

  it('removes the key offline, once confirmed, and turns the assistant off', async () => {
    const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
    const wrapper = await open(settings({ keySet: true, enabled: true, ready: true }))
    vi.mocked(api.ai.saveSettings).mockResolvedValue(settings())
    vi.mocked(api.ai.models).mockClear()
    await button(wrapper, 'Remove key').trigger('click')
    await flushPromises()
    expect(ask).toHaveBeenCalledWith(
      expect.objectContaining({
        question: 'Remove the key?',
        description: expect.stringContaining('revoke it at DeepInfra') as string,
      }),
    )
    expect(api.ai.saveSettings).toHaveBeenCalledWith({
      enabled: false,
      model: DEFAULT,
      clearKey: true,
    })
    expect(api.ai.testKey).not.toHaveBeenCalled()
    expect(api.ai.refreshModels).not.toHaveBeenCalled()
    expect(field(wrapper, 'ai-key').element.value).toBe('')
    expect(wrapper.find('#ai-enabled:checked').exists()).toBe(false)
  })

  it('forgets a typed key when the saved one is removed', async () => {
    vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
    const wrapper = await open(settings({ keySet: true, enabled: true, ready: true }))
    await button(wrapper, 'Replace').trigger('click')
    await field(wrapper, 'ai-key').setValue('typed-key')
    vi.mocked(api.ai.saveSettings).mockResolvedValue(settings())
    await button(wrapper, 'Remove key').trigger('click')
    await flushPromises()
    expect(field(wrapper, 'ai-key').element.value).toBe('')
    expect(wrapper.text()).not.toContain('typed-key')
  })

  it('leaves the key alone when the confirm is declined', async () => {
    vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(false)
    const wrapper = await open(settings({ keySet: true }))
    await button(wrapper, 'Remove key').trigger('click')
    await flushPromises()
    expect(api.ai.saveSettings).not.toHaveBeenCalled()
  })

  it('cannot be turned on until a key is saved, however much is typed', async () => {
    const wrapper = await open()
    expect(wrapper.get<HTMLInputElement>('#ai-enabled').element.disabled).toBe(true)
    await field(wrapper, 'ai-key').setValue('typed-key')
    expect(wrapper.get<HTMLInputElement>('#ai-enabled').element.disabled).toBe(true)
  })

  it('turns on by the switch alone: no typed key and no unsaved model go with it', async () => {
    const wrapper = await open(settings({ keySet: true }), loaded)
    await button(wrapper, 'Replace').trigger('click')
    await field(wrapper, 'ai-key').setValue('typed-key')
    await wrapper.get('#ai-model').setValue(OTHER)
    vi.mocked(api.ai.saveSettings).mockResolvedValue(
      settings({ enabled: true, ready: true, keySet: true, modelState: 'ok' }),
    )
    await wrapper.get('#ai-enabled').setValue(true)
    await flushPromises()
    expect(api.ai.saveSettings).toHaveBeenCalledTimes(1)
    expect(api.ai.saveSettings).toHaveBeenCalledWith({ enabled: true, model: DEFAULT })
    expect(wrapper.get<HTMLInputElement>('#ai-enabled').element.checked).toBe(true)
    expect(field(wrapper, 'ai-key').element.value).toBe('typed-key')
    expect(wrapper.get<HTMLSelectElement>('#ai-model').element.value).toBe(OTHER)
    expect(button(wrapper, 'Save').element.disabled).toBe(false)
  })

  it('turns off offline, without sending the key', async () => {
    const wrapper = await open(settings({ keySet: true, enabled: true, ready: true }))
    expect(wrapper.get<HTMLInputElement>('#ai-enabled').element.checked).toBe(true)
    vi.mocked(api.ai.saveSettings).mockResolvedValue(settings({ keySet: true }))
    await wrapper.get('#ai-enabled').setValue(false)
    await flushPromises()
    expect(api.ai.saveSettings).toHaveBeenCalledWith({ enabled: false, model: DEFAULT })
    expect(api.ai.testKey).not.toHaveBeenCalled()
  })

  it('shows why a save was refused and puts the switch back', async () => {
    const wrapper = await open(settings({ keySet: true }))
    vi.mocked(api.ai.saveSettings).mockRejectedValue(new Error('DeepInfra refused this key'))
    await wrapper.get('#ai-enabled').setValue(true)
    await flushPromises()
    expect(wrapper.get('[role=alert]').text()).toBe('DeepInfra refused this key')
    expect(wrapper.get<HTMLInputElement>('#ai-enabled').element.checked).toBe(false)
  })

  it('saves a key while off without a word about DeepInfra, and checks it when on', async () => {
    let wrapper = await open()
    await field(wrapper, 'ai-key').setValue('typed-key')
    expect(wrapper.text()).not.toContain('Checks the key and')
    expect(wrapper.text().match(/Checks the key with DeepInfra\./g)).toHaveLength(1)
    vi.mocked(api.ai.saveSettings).mockResolvedValue(settings({ keySet: true }))
    await button(wrapper, 'Save').trigger('click')
    await flushPromises()
    expect(api.ai.saveSettings).toHaveBeenCalledWith({
      enabled: false,
      model: DEFAULT,
      key: 'typed-key',
    })
    expect(field(wrapper, 'ai-key').element.value).toBe('A key is saved')

    wrapper = await open(settings({ keySet: true, enabled: true, ready: true }))
    await button(wrapper, 'Replace').trigger('click')
    await field(wrapper, 'ai-key').setValue('typed-key')
    expect(wrapper.text().match(/Checks the key with DeepInfra\./g)).toHaveLength(2)
  })

  it('saves only what changed: nothing to save until the key or the model changes', async () => {
    const wrapper = await open(settings({ keySet: true, enabled: true, ready: true }), loaded)
    expect(button(wrapper, 'Save').element.disabled).toBe(true)
    await wrapper.get('#ai-model').setValue(OTHER)
    expect(button(wrapper, 'Save').element.disabled).toBe(false)
    expect(wrapper.text()).toContain('Checks the model with DeepInfra.')
    vi.mocked(api.ai.saveSettings).mockResolvedValue(
      settings({ keySet: true, enabled: true, ready: true, model: OTHER }),
    )
    await button(wrapper, 'Save').trigger('click')
    await flushPromises()
    expect(api.ai.saveSettings).toHaveBeenCalledWith({ enabled: true, model: OTHER })
    expect(button(wrapper, 'Save').element.disabled).toBe(true)
  })

  it('tests a typed key, and the saved one when none is typed', async () => {
    const wrapper = await open()
    expect(button(wrapper, 'Test key').element.disabled).toBe(true)
    await field(wrapper, 'ai-key').setValue('typed-key')
    vi.mocked(api.ai.testKey).mockResolvedValue({ ok: false, reason: 'auth' })
    await button(wrapper, 'Test key').trigger('click')
    await flushPromises()
    expect(api.ai.testKey).toHaveBeenLastCalledWith('typed-key')
    expect(wrapper.get('[role=status]').text()).toBe('DeepInfra refused this key.')

    const saved = await open(settings({ keySet: true }))
    vi.mocked(api.ai.testKey).mockResolvedValue({ ok: true })
    await button(saved, 'Test key').trigger('click')
    await flushPromises()
    expect(api.ai.testKey).toHaveBeenLastCalledWith('')
    expect(saved.get('[role=status]').text()).toBe('DeepInfra accepts this key.')
  })
})
