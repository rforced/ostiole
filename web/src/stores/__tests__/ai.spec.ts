import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { ApiError, api } from '@/lib/api'
import type { AiModelsReply, AiSettingsReply } from '@/lib/types.gen'
import { useAiStore } from '@/stores/ai'

const reply = (over: Partial<AiSettingsReply> = {}): AiSettingsReply => ({
  enabled: false,
  ready: false,
  model: 'acme/model-a',
  keySet: false,
  modelState: 'unknown',
  ...over,
})

const list: AiModelsReply = {
  models: [
    {
      id: 'acme/model-a',
      inPerM: 0.2,
      outPerM: 0.6,
      context: 64000,
      reasoning: true,
      default: true,
    },
  ],
  fetchedAt: '2026-12-09T10:00:00Z',
}

describe('AI store', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.restoreAllMocks()
  })

  it('reads the settings and the cached models, and reaches nothing else', async () => {
    const settings = vi
      .spyOn(api.ai, 'settings')
      .mockResolvedValue(reply({ enabled: true, ready: true }))
    const models = vi.spyOn(api.ai, 'models').mockResolvedValue(list)
    const refresh = vi.spyOn(api.ai, 'refreshModels')
    const store = useAiStore()
    expect(store.ready).toBe(false)
    await store.loadSettings()
    await store.loadModels()
    expect(store.ready).toBe(true)
    expect(store.models).toEqual(list)
    expect(settings).toHaveBeenCalledTimes(1)
    expect(models).toHaveBeenCalledTimes(1)
    expect(refresh).not.toHaveBeenCalled()
  })

  it('keeps what it read when a save is refused', async () => {
    vi.spyOn(api.ai, 'settings').mockResolvedValue(reply({ keySet: true }))
    const store = useAiStore()
    await store.loadSettings()
    vi.spyOn(api.ai, 'saveSettings').mockRejectedValue(new Error('DeepInfra refused this key'))
    await expect(store.save({ enabled: true, model: 'acme/model-a' })).rejects.toThrow('refused')
    expect(store.settings?.enabled).toBe(false)
  })

  it('reads the settings again when another admin got in front of a save', async () => {
    vi.spyOn(api.ai, 'settings').mockResolvedValue(reply({ keySet: false }))
    const store = useAiStore()
    store.settings = reply({ keySet: true, enabled: true })
    vi.spyOn(api.ai, 'saveSettings').mockRejectedValue(
      new ApiError(409, 'the settings changed', [], 'settings_changed'),
    )
    await expect(store.save({ enabled: true, model: 'acme/model-a' })).rejects.toThrow('changed')
    expect(store.settings?.keySet).toBe(false)
    expect(api.ai.settings).toHaveBeenCalledTimes(1)
  })

  it('reads them again after a restore that lost to another save too', async () => {
    vi.spyOn(api.ai, 'settings').mockResolvedValue(reply({ keySet: false }))
    const store = useAiStore()
    store.settings = reply({ keySet: true })
    vi.spyOn(api.ai, 'restore').mockRejectedValue(
      new ApiError(409, 'the settings changed', [], 'settings_changed'),
    )
    await expect(store.restore({ remote: 'copy' })).rejects.toThrow('changed')
    expect(store.settings?.keySet).toBe(false)
  })

  it('does not read again after any other refusal', async () => {
    const read = vi.spyOn(api.ai, 'settings').mockResolvedValue(reply())
    const store = useAiStore()
    vi.spyOn(api.ai, 'saveSettings').mockRejectedValue(new ApiError(400, 'no', [], 'bad'))
    await expect(store.save({ enabled: true, model: 'm' })).rejects.toThrow('no')
    expect(read).not.toHaveBeenCalled()
  })

  it('takes the reply of a save, and reads the list again', async () => {
    vi.spyOn(api.ai, 'saveSettings').mockResolvedValue(
      reply({ enabled: true, ready: true, keySet: true }),
    )
    const models = vi.spyOn(api.ai, 'models').mockResolvedValue(list)
    const store = useAiStore()
    await store.save({ enabled: true, model: 'acme/model-a', key: 'k' })
    expect(store.settings?.enabled).toBe(true)
    expect(models).toHaveBeenCalledTimes(1)
  })

  // The write worked; a read after it that fails is not a failed save.
  it('does not report a failed read after a save that worked', async () => {
    vi.spyOn(api.ai, 'saveSettings').mockResolvedValue(reply({ keySet: true }))
    vi.spyOn(api.ai, 'models').mockRejectedValue(new Error('offline'))
    const store = useAiStore()
    await expect(store.save({ enabled: false, model: 'acme/model-a' })).resolves.toBeUndefined()
    expect(store.settings?.keySet).toBe(true)
  })

  it('loads the model list only when asked to, then reads the settings from the cache', async () => {
    const refresh = vi.spyOn(api.ai, 'refreshModels').mockResolvedValue(list)
    const settings = vi
      .spyOn(api.ai, 'settings')
      .mockResolvedValue(reply({ modelState: 'ok', inPerM: 0.2 }))
    const store = useAiStore()
    await store.refreshModels()
    expect(refresh).toHaveBeenCalledTimes(1)
    expect(store.models).toEqual(list)
    expect(store.settings?.modelState).toBe('ok')
    expect(settings).toHaveBeenCalledTimes(1)
  })

  it('takes the settings a restore wrote', async () => {
    const restore = vi
      .spyOn(api.ai, 'restore')
      .mockResolvedValue(reply({ enabled: true, keySet: true }))
    vi.spyOn(api.ai, 'models').mockResolvedValue(list)
    const store = useAiStore()
    await store.restore({ remote: 'copy-1', passphrase: 'x' })
    expect(restore).toHaveBeenCalledWith({ remote: 'copy-1', passphrase: 'x' })
    expect(store.settings?.enabled).toBe(true)
  })

  it('forgets everything on reset', async () => {
    vi.spyOn(api.ai, 'settings').mockResolvedValue(reply({ enabled: true, ready: true }))
    vi.spyOn(api.ai, 'models').mockResolvedValue(list)
    const store = useAiStore()
    await store.loadSettings()
    await store.loadModels()
    store.reset()
    expect(store.settings).toBeNull()
    expect(store.models).toBeNull()
    expect(store.ready).toBe(false)
  })
})
