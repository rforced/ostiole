import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { ApiError, api } from '@/lib/api'
import type {
  AiAskReply,
  AiModelsReply,
  AiSettingsReply,
  AiTestReply,
  Alias,
  Config,
  Rule,
} from '@/lib/types.gen'
import {
  OFF_TEXT,
  SELF_SIGNED,
  failureText,
  settingsText,
  summaryFailure,
  summaryRefusal,
  useAiStore,
} from '@/stores/ai'
import { useConfigStore } from '@/stores/config'
import { fixture, must } from '@/test/fixtures'

const reply = (over: Partial<AiSettingsReply> = {}): AiSettingsReply => ({
  enabled: false,
  ready: false,
  model: 'acme/model-a',
  host: 'api.example.com',
  endpoint: 'https://api.example.com/v1',
  keySet: false,
  plainHttp: false,
  updated: '2026-12-10T09:00:00Z',
  ...over,
})

const list: AiModelsReply = {
  models: [{ id: 'acme/model-a' }],
  state: 'listed',
  fetchedAt: '2026-12-09T10:00:00Z',
  skipped: 0,
  truncated: false,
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

  it('shares one read of the settings between callers that ask while it is in flight', async () => {
    let answer: (r: AiSettingsReply) => void = () => {}
    const read = vi
      .spyOn(api.ai, 'settings')
      .mockReturnValueOnce(new Promise((r) => (answer = r)))
      .mockResolvedValue(reply({ model: 'acme/model-b' }))
    const store = useAiStore()
    const first = store.loadSettings()
    const second = store.loadSettings()
    answer(reply({ enabled: true, ready: true }))
    await Promise.all([first, second])
    expect(read).toHaveBeenCalledTimes(1)
    expect(store.settings?.ready).toBe(true)

    // Once it is over, the next call reads again.
    await store.loadSettings()
    expect(read).toHaveBeenCalledTimes(2)
    expect(store.settings?.model).toBe('acme/model-b')
  })

  it('lets every caller of a read that failed see the failure, and the next one try again', async () => {
    let fail: (e: Error) => void = () => {}
    const read = vi
      .spyOn(api.ai, 'settings')
      .mockReturnValueOnce(new Promise((_, reject) => (fail = reject)))
      .mockResolvedValue(reply())
    const store = useAiStore()
    const first = store.loadSettings()
    const second = store.loadSettings()
    fail(new Error('the AI assistant is not available'))
    await expect(first).rejects.toThrow('not available')
    await expect(second).rejects.toThrow('not available')
    expect(store.settings).toBeNull()
    await store.loadSettings()
    expect(read).toHaveBeenCalledTimes(2)
    expect(store.settings).not.toBeNull()
  })

  it('keeps nothing of a read that a reset overtook, and starts a new read afterwards', async () => {
    let answer: (r: AiSettingsReply) => void = () => {}
    const read = vi
      .spyOn(api.ai, 'settings')
      .mockReturnValueOnce(new Promise((r) => (answer = r)))
      .mockResolvedValue(reply({ model: 'acme/model-b' }))
    const store = useAiStore()
    const reading = store.loadSettings()
    store.reset()
    answer(reply({ enabled: true, ready: true, endpoint: 'https://admin.example.com/v1' }))
    await reading
    expect(store.settings).toBeNull()

    // The next session does not join the old read.
    await store.loadSettings()
    expect(read).toHaveBeenCalledTimes(2)
    expect(store.settings?.model).toBe('acme/model-b')
  })

  it('keeps what a save wrote when an older read answers after it', async () => {
    let answer: (r: AiSettingsReply) => void = () => {}
    vi.spyOn(api.ai, 'settings').mockReturnValueOnce(new Promise((r) => (answer = r)))
    vi.spyOn(api.ai, 'models').mockResolvedValue(list)
    vi.spyOn(api.ai, 'saveSettings').mockResolvedValue(
      reply({ enabled: true, ready: true, updated: '2026-12-10T10:00:00Z' }),
    )
    const store = useAiStore()
    const reading = store.loadSettings()
    await store.save({
      enabled: true,
      model: 'acme/model-a',
      endpoint: 'https://api.example.com/v1',
    })
    answer(reply({ enabled: false, updated: '2026-12-10T09:00:00Z' }))
    await reading
    expect(store.settings).toMatchObject({ enabled: true, updated: '2026-12-10T10:00:00Z' })
  })

  it('reads again after a test or a failed call, not from a read that began before it', async () => {
    const answers: ((r: AiSettingsReply) => void)[] = []
    const read = vi
      .spyOn(api.ai, 'settings')
      .mockImplementation(() => new Promise((r) => answers.push(r)))
    vi.spyOn(api.ai, 'test').mockResolvedValue({ ok: true })
    const store = useAiStore()
    const older = store.loadSettings()
    const testing = store.test()
    await vi.waitFor(() => expect(read).toHaveBeenCalledTimes(2))
    answers[1]?.(reply({ mode: 'object' }))
    await testing
    answers[0]?.(reply({ mode: 'prompt' }))
    await older
    expect(store.settings?.mode).toBe('object')

    vi.spyOn(api.ai, 'refreshModels').mockRejectedValue(new ApiError(502, 'down', [], 'upstream'))
    const early = store.loadSettings()
    const failing = store.refreshModels().catch(() => undefined)
    await vi.waitFor(() => expect(read).toHaveBeenCalledTimes(4))
    answers[3]?.(reply({ mode: 'schema' }))
    await failing
    answers[2]?.(reply({ mode: 'prompt' }))
    await early
    expect(store.settings?.mode).toBe('schema')
  })

  describe('a call that returns after the store was reset', () => {
    /** A call to the router that answers when the test says. */
    function pending<T>() {
      let answer: (r: T) => void = () => {}
      let fail: (e: Error) => void = () => {}
      const promise = new Promise<T>((resolve, reject) => {
        answer = resolve
        fail = reject
      })
      return { promise, answer, fail }
    }

    it('leaves no settings and starts no read after a save', async () => {
      const call = pending<AiSettingsReply>()
      vi.spyOn(api.ai, 'saveSettings').mockReturnValue(call.promise)
      const settings = vi.spyOn(api.ai, 'settings')
      const models = vi.spyOn(api.ai, 'models')
      const store = useAiStore()
      const saving = store.save({ enabled: true, model: 'acme/model-a' })
      store.reset()
      call.answer(reply({ enabled: true, ready: true, endpoint: 'https://admin.example.com/v1' }))
      await saving
      expect(store.settings).toBeNull()
      expect(store.models).toBeNull()
      expect(settings).not.toHaveBeenCalled()
      expect(models).not.toHaveBeenCalled()
    })

    it('leaves no settings and starts no read after a restore', async () => {
      const call = pending<AiSettingsReply>()
      vi.spyOn(api.ai, 'restore').mockReturnValue(call.promise)
      const settings = vi.spyOn(api.ai, 'settings')
      const models = vi.spyOn(api.ai, 'models')
      const store = useAiStore()
      const restoring = store.restore({ remote: 'weekly', passphrase: '' })
      store.reset()
      call.answer(reply({ keySet: true }))
      await restoring
      expect(store.settings).toBeNull()
      expect(settings).not.toHaveBeenCalled()
      expect(models).not.toHaveBeenCalled()
    })

    it('does not read again for a save that was refused as out of date', async () => {
      const call = pending<AiSettingsReply>()
      vi.spyOn(api.ai, 'saveSettings').mockReturnValue(call.promise)
      const settings = vi.spyOn(api.ai, 'settings')
      const models = vi.spyOn(api.ai, 'models')
      const store = useAiStore()
      const saving = store.save({ enabled: true, model: 'acme/model-a' })
      store.reset()
      call.fail(new ApiError(409, 'moved', [], 'settings_changed'))
      await expect(saving).rejects.toThrow('moved')
      expect(settings).not.toHaveBeenCalled()
      expect(models).not.toHaveBeenCalled()
    })

    it('leaves no models and starts no read after a refresh', async () => {
      const call = pending<AiModelsReply>()
      vi.spyOn(api.ai, 'refreshModels').mockReturnValue(call.promise)
      const settings = vi.spyOn(api.ai, 'settings')
      const store = useAiStore()
      const refreshing = store.refreshModels()
      store.reset()
      call.answer(list)
      await refreshing
      expect(store.models).toBeNull()
      expect(store.settings).toBeNull()
      expect(settings).not.toHaveBeenCalled()
    })

    it('starts no read after a test that answered, or one that failed', async () => {
      const settings = vi.spyOn(api.ai, 'settings')
      const models = vi.spyOn(api.ai, 'models')
      const store = useAiStore()

      const answered = pending<AiTestReply>()
      vi.spyOn(api.ai, 'test').mockReturnValueOnce(answered.promise)
      const first = store.test()
      store.reset()
      answered.answer({ ok: true })
      await expect(first).resolves.toMatchObject({ ok: true })

      const failed = pending<AiTestReply>()
      vi.spyOn(api.ai, 'test').mockReturnValueOnce(failed.promise)
      const second = store.test()
      store.reset()
      failed.fail(new ApiError(409, 'moved', [], 'settings_changed'))
      await expect(second).rejects.toThrow('moved')

      expect(store.settings).toBeNull()
      expect(settings).not.toHaveBeenCalled()
      expect(models).not.toHaveBeenCalled()
    })

    it('leaves no models after a list that was being read', async () => {
      const call = pending<AiModelsReply>()
      vi.spyOn(api.ai, 'models').mockReturnValue(call.promise)
      const store = useAiStore()
      const loading = store.loadModels()
      store.reset()
      call.answer(list)
      await loading
      expect(store.models).toBeNull()
    })

    it('still writes what a call returns when no reset came between', async () => {
      const call = pending<AiModelsReply>()
      vi.spyOn(api.ai, 'refreshModels').mockReturnValue(call.promise)
      vi.spyOn(api.ai, 'settings').mockResolvedValue(reply({ enabled: true, ready: true }))
      const store = useAiStore()
      const refreshing = store.refreshModels()
      call.answer(list)
      await refreshing
      expect(store.models).toEqual(list)
      expect(store.settings?.ready).toBe(true)
    })
  })

  it('keeps what it read when a save is refused', async () => {
    vi.spyOn(api.ai, 'settings').mockResolvedValue(reply({ keySet: true }))
    const store = useAiStore()
    await store.loadSettings()
    vi.spyOn(api.ai, 'saveSettings').mockRejectedValue(new Error('the endpoint refused this key'))
    await expect(store.save({ enabled: true, model: 'acme/model-a' })).rejects.toThrow('refused')
    expect(store.settings?.enabled).toBe(false)
  })

  // The stamp is what makes a form built from old settings lose to a newer save.
  it('sends the stamp it read as basedOn and the saved endpoint when none is named', async () => {
    const put = vi.spyOn(api.ai, 'saveSettings').mockResolvedValue(reply({ enabled: true }))
    vi.spyOn(api.ai, 'models').mockResolvedValue(list)
    const store = useAiStore()
    store.settings = reply({ updated: '2026-12-10T09:30:00Z' })
    await store.save({ enabled: true, model: 'acme/model-a' })
    expect(put).toHaveBeenLastCalledWith({
      enabled: true,
      model: 'acme/model-a',
      endpoint: 'https://api.example.com/v1',
      basedOn: '2026-12-10T09:30:00Z',
    })

    await store.save({
      enabled: false,
      model: 'm',
      endpoint: 'https://other.example.com/v1',
      key: 'k',
    })
    expect(put).toHaveBeenLastCalledWith({
      enabled: false,
      model: 'm',
      endpoint: 'https://other.example.com/v1',
      key: 'k',
      basedOn: '2026-12-10T09:00:00Z',
    })
  })

  it('names nothing and sends an empty stamp for settings never saved', async () => {
    const put = vi.spyOn(api.ai, 'saveSettings').mockResolvedValue(reply())
    vi.spyOn(api.ai, 'models').mockResolvedValue(list)
    const store = useAiStore()
    store.settings = {
      enabled: false,
      ready: false,
      model: '',
      host: '',
      endpoint: '',
      updated: '',
    }
    await store.save({ enabled: false, model: '', endpoint: 'https://api.example.com/v1' })
    expect(put).toHaveBeenLastCalledWith({
      enabled: false,
      model: '',
      endpoint: 'https://api.example.com/v1',
      basedOn: '',
    })
  })

  it('hands back the reply, which says when the key was dropped', async () => {
    vi.spyOn(api.ai, 'saveSettings').mockResolvedValue(reply({ keyCleared: true }))
    vi.spyOn(api.ai, 'models').mockResolvedValue(list)
    const store = useAiStore()
    const saved = await store.save({
      enabled: false,
      model: 'm',
      endpoint: 'https://b.example.com/v1',
    })
    expect(saved.keyCleared).toBe(true)
  })

  it('tests the saved settings by the stamp it read, and reads them again whatever the answer', async () => {
    const read = vi
      .spyOn(api.ai, 'settings')
      .mockResolvedValue(reply({ mode: 'object', updated: 'T8' }))
    const test = vi.spyOn(api.ai, 'test').mockResolvedValue({ ok: true, mode: 'object' })
    const store = useAiStore()
    store.settings = reply({ updated: 'T7' })
    expect(await store.test()).toEqual({ ok: true, mode: 'object' })
    expect(test).toHaveBeenCalledWith({ basedOn: 'T7' })
    expect(read).toHaveBeenCalledTimes(1)
    expect(store.settings?.mode).toBe('object')

    // The words for a refusal depend on the key that is saved, so a failed test reads it too.
    test.mockResolvedValue({ ok: false, reason: 'auth' })
    read.mockResolvedValue(reply({ keySet: true, updated: 'T9' }))
    expect(await store.test()).toEqual({ ok: false, reason: 'auth' })
    expect(test).toHaveBeenLastCalledWith({ basedOn: 'T8' })
    expect(read).toHaveBeenCalledTimes(2)
    expect(store.settings?.keySet).toBe(true)
  })

  it('sends an empty stamp when it has read no settings, which the router refuses', async () => {
    vi.spyOn(api.ai, 'settings').mockResolvedValue(reply())
    const test = vi.spyOn(api.ai, 'test').mockResolvedValue({ ok: false, reason: 'auth' })
    await useAiStore().test()
    expect(test).toHaveBeenCalledWith({ basedOn: '' })
  })

  describe('when a test or a load of the models finds the settings moved', () => {
    const other: AiModelsReply = {
      models: [{ id: 'other/model' }],
      state: 'listed',
      skipped: 0,
      truncated: false,
    }

    it.each([
      ['test', 'settings_changed'],
      ['test', 'not_set_up'],
      ['refreshModels', 'settings_changed'],
      ['refreshModels', 'no_endpoint'],
    ] as const)(
      'reads the settings and the list again after %s says %s, and keeps the refusal',
      async (call, code) => {
        vi.spyOn(api.ai, 'settings').mockResolvedValue(
          reply({ endpoint: 'https://b.example.com/v1' }),
        )
        vi.spyOn(api.ai, 'models').mockResolvedValue(other)
        vi.spyOn(api.ai, call).mockRejectedValue(new ApiError(409, 'moved', [], code))
        const store = useAiStore()
        store.settings = reply()
        store.models = list
        await expect(store[call]()).rejects.toMatchObject({ code })
        expect(api.ai.settings).toHaveBeenCalledTimes(1)
        expect(api.ai.models).toHaveBeenCalledTimes(1)
        expect(store.settings?.endpoint).toBe('https://b.example.com/v1')
        expect(store.models).toEqual(other)
      },
    )

    it('reads the settings, but not the list, after any other failure', async () => {
      const read = vi
        .spyOn(api.ai, 'settings')
        .mockResolvedValue(reply({ keySet: true, updated: 'T7' }))
      const models = vi.spyOn(api.ai, 'models').mockResolvedValue(list)
      vi.spyOn(api.ai, 'test').mockRejectedValue(new ApiError(429, 'busy', [], ''))
      const refresh = vi
        .spyOn(api.ai, 'refreshModels')
        .mockRejectedValue(new ApiError(422, 'refused', [], 'key_refused'))
      const store = useAiStore()
      store.settings = reply({ updated: 'T7' })
      await expect(store.test()).rejects.toThrow('busy')
      expect(read).toHaveBeenCalledTimes(1)
      expect(store.settings?.keySet).toBe(true)
      await expect(store.refreshModels()).rejects.toThrow('refused')
      expect(refresh).toHaveBeenCalledWith({ basedOn: 'T7' })
      expect(read).toHaveBeenCalledTimes(2)
      expect(models).not.toHaveBeenCalled()
    })

    it('is not hidden by a read that fails', async () => {
      vi.spyOn(api.ai, 'settings').mockRejectedValue(new Error('offline'))
      vi.spyOn(api.ai, 'models').mockRejectedValue(new Error('offline'))
      vi.spyOn(api.ai, 'test').mockRejectedValue(new ApiError(409, 'moved', [], 'settings_changed'))
      await expect(useAiStore().test()).rejects.toMatchObject({ code: 'settings_changed' })
    })
  })

  it('reads the settings again when another admin got in front of a save', async () => {
    vi.spyOn(api.ai, 'settings').mockResolvedValue(reply({ keySet: false }))
    const other: AiModelsReply = {
      models: [{ id: 'other/model' }],
      state: 'listed',
      skipped: 0,
      truncated: false,
    }
    vi.spyOn(api.ai, 'models').mockResolvedValue(other)
    const store = useAiStore()
    store.settings = reply({ keySet: true, enabled: true })
    store.models = list
    vi.spyOn(api.ai, 'saveSettings').mockRejectedValue(
      new ApiError(409, 'the settings changed', [], 'settings_changed'),
    )
    await expect(store.save({ enabled: true, model: 'acme/model-a' })).rejects.toThrow('changed')
    expect(store.settings?.keySet).toBe(false)
    expect(api.ai.settings).toHaveBeenCalledTimes(1)
    // The list that was shown belonged to the endpoint that was saved before.
    expect(api.ai.models).toHaveBeenCalledTimes(1)
    expect(store.models).toEqual(other)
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
    await expect(store.save({ enabled: false, model: 'acme/model-a' })).resolves.toMatchObject({
      keySet: true,
    })
    expect(store.settings?.keySet).toBe(true)
  })

  it('loads the model list only when asked to, then reads the settings again', async () => {
    const refresh = vi.spyOn(api.ai, 'refreshModels').mockResolvedValue(list)
    const settings = vi.spyOn(api.ai, 'settings').mockResolvedValue(reply({ keySet: true }))
    const store = useAiStore()
    await store.refreshModels()
    expect(refresh).toHaveBeenCalledTimes(1)
    expect(store.models).toEqual(list)
    expect(store.settings?.keySet).toBe(true)
    expect(settings).toHaveBeenCalledTimes(1)
  })

  describe('a settings failure in a sentence', () => {
    const e = (status: number, message: string, code = '', retryAfter = 0) => {
      const err = new ApiError(status, message, [], code)
      err.retryAfter = retryAfter
      return err
    }

    it('by its code', () => {
      expect(settingsText(e(409, 'x', 'settings_changed'))).toBe(
        'These settings changed elsewhere. Check them and try again.',
      )
      expect(settingsText(e(502, 'x', 'certificate'))).toBe(SELF_SIGNED)
      expect(settingsText(e(409, 'x', 'no_endpoint'))).toBe(
        'These settings changed elsewhere. Check them and try again.',
      )
      expect(settingsText(e(409, 'x', 'not_set_up'))).toBe(
        'These settings changed elsewhere. Check them and try again.',
      )
      expect(settingsText(e(429, 'busy', 'models_busy', 5))).toBe(
        'The models are already being loaded. Try again in a moment.',
      )
      expect(settingsText(e(429, 'too many requests', '', 20))).toBe(
        'Too many tries. Try again in 20 seconds.',
      )
      expect(settingsText(new Error('offline'))).toBe('Offline.')
      expect(settingsText(e(400, 'the address is empty', 'bad'))).toBe('The address is empty.')
    })

    // One sentence per failure, whichever call met it and however the server said it.
    it.each([
      ['key_refused', 'auth'],
      ['model_refused', 'model'],
      ['too_small', 'too_small'],
      ['request_refused', 'request_refused'],
      ['endpoint_refused', 'endpoint_refused'],
      ['quota', 'quota'],
      ['timeout', 'timeout'],
      ['canceled', 'canceled'],
      ['upstream', 'upstream'],
      ['bad_reply', 'bad_reply'],
      ['unknown_host', 'unknown_host'],
    ])('says %s as the test says %s', (code, reason) => {
      const text = failureText(reason)
      expect(text).toBeTruthy()
      expect(settingsText(e(422, 'the server wording; with a semicolon', code))).toBe(text)
      expect(text).not.toContain(';')
    })

    it('adds that nothing was saved to a 502 of a save, and to no other answer', () => {
      expect(settingsText(e(502, 'x', 'upstream'), { saved: true })).toBe(
        'The endpoint did not answer properly. Nothing was saved.',
      )
      expect(settingsText(e(502, 'x', 'upstream'))).toBe('The endpoint did not answer properly.')
      expect(settingsText(e(422, 'x', 'model_refused'), { saved: true })).toBe(failureText('model'))
    })

    it('adds the status and the request id the router read out of an upstream failure', () => {
      const said = (message: string, options = {}) =>
        settingsText(e(502, message, 'upstream'), options)
      expect(said('the endpoint did not answer properly: upstream HTTP 503 (request abc-1)')).toBe(
        'The endpoint did not answer properly. It answered HTTP 503 (request abc-1).',
      )
      expect(said('the endpoint did not answer properly: upstream HTTP 200')).toBe(
        'The endpoint did not answer properly. It answered HTTP 200.',
      )
      expect(said('upstream HTTP 502 (request r.1); nothing was saved', { saved: true })).toBe(
        'The endpoint did not answer properly. It answered HTTP 502 (request r.1). Nothing was saved.',
      )
      expect(said('the endpoint did not answer properly (request lone)')).toBe(
        'The endpoint did not answer properly.',
      )
      expect(said('the endpoint did not answer properly')).toBe(
        'The endpoint did not answer properly.',
      )
      expect(settingsText(e(502, 'upstream HTTP 503', 'timeout'))).toBe(failureText('timeout'))
    })

    it('says the endpoint wants a key when none went with a call it refused', () => {
      expect(settingsText(e(422, 'x', 'key_refused'))).toBe('The endpoint refused the key.')
      expect(settingsText(e(422, 'x', 'key_refused'), { keyless: true })).toBe(
        'The endpoint wants a key.',
      )
      expect(failureText('auth', true)).toBe('The endpoint wants a key.')
      expect(failureText('model', true)).toBe(failureText('model'))
      expect(failureText('nonsense')).toBeUndefined()
    })

    it('points a model too small at medium or high effort to a lower one', () => {
      const lower =
        "The model's context is smaller than an answer needs at this reasoning effort; try a lower effort."
      expect(failureText('too_small', false, true)).toBe(lower)
      expect(failureText('too_small')).toBe("The model's context is smaller than an answer needs.")
      expect(failureText('request_refused', false, true)).toBe(failureText('request_refused'))
      expect(settingsText(e(422, 'x', 'too_small'), { saved: true, highEffort: true })).toBe(lower)
      expect(settingsText(e(422, 'x', 'too_small'), { saved: true })).toBe(
        "The model's context is smaller than an answer needs.",
      )
    })

    it('names no answer size when the endpoint refuses the request', () => {
      expect(failureText('request_refused')).toBe(
        'The endpoint refused the request. The model may not accept this request or its reply token limit.',
      )
    })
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

const cfg = fixture<Config>({ version: 3 })

const alias = (name: string): Alias => ({ name, type: 'hosts', entries: ['192.0.2.10'] })
const toAlias = (name: string): Rule => ({
  id: '',
  enabled: true,
  zone: 'lan',
  action: 'accept',
  protocol: 'tcp',
  source: {},
  destination: { alias: name, ports: ['631'] },
})

const proposal = (over: Partial<AiAskReply> = {}): AiAskReply => ({
  status: 'proposal',
  model: 'acme/model-a',
  truncated: false,
  explanation: 'Lets lan reach the printers.',
  items: [
    { kind: 'alias', value: alias('printers'), flags: [], invented: [] },
    { kind: 'rule', value: toAlias('printers'), placeAfter: 'r1', flags: [], invented: [] },
  ],
  usage: { in: 1200, out: 80 },
  ...over,
})

function asking(question = 'let lan reach the printers') {
  const store = useAiStore()
  store.question = question
  return store
}

describe('AI store asking', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.restoreAllMocks()
  })

  it('sends the question and the draft, with the hash of the preview that was read', async () => {
    const ask = vi.spyOn(api.ai, 'ask').mockResolvedValue(proposal())
    const store = asking()
    expect(await store.ask(cfg, 'abc')).toBeNull()
    expect(ask).toHaveBeenCalledWith(
      { question: 'let lan reach the printers', config: cfg, previewHash: 'abc' },
      undefined,
    )
    await store.ask(cfg)
    expect(must(ask.mock.calls[1])[0]).not.toHaveProperty('previewHash')
  })

  it('holds a proposal as items that are not added yet', async () => {
    vi.spyOn(api.ai, 'ask').mockResolvedValue(proposal())
    const store = asking()
    await store.ask(cfg)
    expect(store.outcome).toMatchObject({
      status: 'proposal',
      explanation: 'Lets lan reach the printers.',
    })
    expect(store.items.map((i) => [i.kind, i.placeAfter, i.added])).toEqual([
      ['alias', '', false],
      ['rule', 'r1', false],
    ])
  })

  it('says what each other answer means in one plain sentence', async () => {
    const cases: [AiAskReply, string][] = [
      [
        { status: 'failed', model: 'm', truncated: false, reason: 'bad_reference' },
        "The model's answer pointed at something that does not exist.",
      ],
      [
        { status: 'failed', model: 'm', truncated: false, reason: 'truncated_reply' },
        'The model ran out of room before it finished.',
      ],
      [
        { status: 'failed', model: 'm', truncated: false, reason: 'nope' },
        'The answer could not be used.',
      ],
    ]
    for (const [reply, text] of cases) {
      vi.spyOn(api.ai, 'ask').mockResolvedValue(reply)
      const store = asking()
      await store.ask(cfg)
      expect(store.outcome).toEqual({ status: 'failed', text })
      expect(store.items).toEqual([])
    }
    vi.spyOn(api.ai, 'ask').mockResolvedValue({
      status: 'invalid',
      model: 'm',
      truncated: false,
      issues: [{ path: 'items[0].destination.alias', message: 'unknown alias' }],
    })
    const store = asking()
    await store.ask(cfg)
    expect(store.outcome).toEqual({
      status: 'invalid',
      issues: [{ path: 'items[0].destination.alias', message: 'unknown alias' }],
    })
    vi.spyOn(api.ai, 'ask').mockResolvedValue({
      status: 'empty',
      model: 'm',
      truncated: false,
      explanation: 'Which zone?',
    })
    await store.ask(cfg)
    expect(store.outcome).toEqual({
      status: 'empty',
      explanation: 'Which zone?',
      model: 'm',
      truncated: false,
      usage: undefined,
    })
    vi.spyOn(api.ai, 'ask').mockResolvedValue({
      status: 'empty',
      model: 'm',
      truncated: true,
      explanation: 'Which zone?',
      usage: { in: 40, out: 3 },
    })
    await store.ask(cfg)
    expect(store.outcome).toEqual({
      status: 'empty',
      explanation: 'Which zone?',
      model: 'm',
      truncated: true,
      usage: { in: 40, out: 3 },
    })
  })

  it('turns a refusal into a sentence, and a 429 into how long to wait', async () => {
    const store = asking()
    const refused = (status: number, message: string, code = '', retryAfter = 0) => {
      const e = new ApiError(status, message, [], code)
      e.retryAfter = retryAfter
      vi.spyOn(api.ai, 'ask').mockRejectedValue(e)
    }
    refused(429, 'too many requests', '', 12)
    await store.ask(cfg)
    expect(store.outcome).toEqual({
      status: 'error',
      text: 'Too many questions. Try again in 12 seconds.',
    })
    refused(429, 'too many requests', '', 3417)
    await store.ask(cfg)
    expect(store.outcome).toEqual({
      status: 'error',
      text: 'Too many questions. Try again in 57 minutes.',
    })
    refused(429, 'too many requests', '', 3600)
    await store.ask(cfg)
    expect(store.outcome).toEqual({
      status: 'error',
      text: 'Too many questions. Try again in 1 hour.',
    })
    refused(429, 'too many requests', '', 1)
    await store.ask(cfg)
    expect(store.outcome).toEqual({
      status: 'error',
      text: 'Too many questions. Try again in 1 second.',
    })
    refused(409, 'the AI assistant is off', 'ai_off')
    await store.ask(cfg)
    expect(store.outcome).toEqual({ status: 'error', text: 'The AI assistant is turned off.' })
    refused(409, 'x', 'not_set_up')
    await store.ask(cfg)
    expect(store.outcome).toEqual({
      status: 'error',
      text: 'The AI assistant is not set up. An administrator can finish it under System › General.',
    })
    refused(502, 'x', 'request_refused')
    await store.ask(cfg)
    expect(store.outcome).toEqual({
      status: 'error',
      text: 'The endpoint refused the request. An administrator can test it under System › General.',
    })
    refused(502, 'x', 'endpoint_refused')
    await store.ask(cfg)
    expect(store.outcome).toMatchObject({ status: 'error' })
    expect((store.outcome as { text: string }).text).toContain("the endpoint's address")
    refused(502, 'x', 'unknown_host')
    await store.ask(cfg)
    expect(store.outcome).toEqual({
      status: 'error',
      text: "The endpoint's name does not resolve. An administrator can check its address under System › General.",
    })
    refused(502, 'the endpoint did not answer in time', 'timeout')
    await store.ask(cfg)
    expect(store.outcome).toEqual({
      status: 'error',
      text: 'The endpoint did not answer in time.',
    })
    refused(502, 'the request is larger than this model accepts', 'too_large')
    await store.ask(cfg)
    expect(store.outcome).toEqual({
      status: 'error',
      text: 'The request is larger than this model accepts. An administrator can check it under System › General.',
    })
    refused(502, 'the endpoint refused the API key', 'auth')
    await store.ask(cfg)
    expect(store.outcome).toEqual({
      status: 'error',
      text: 'The endpoint did not accept the key, or needs one. An administrator can check it under System › General.',
    })
    refused(502, 'the endpoint does not know this model', 'model_unavailable')
    await store.ask(cfg)
    expect(store.outcome).toEqual({
      status: 'error',
      text: 'The endpoint does not know this model. An administrator can check it under System › General.',
    })
    refused(429, 'a question from this account is still waiting', 'ask_busy', 5)
    await store.ask(cfg)
    expect(store.outcome).toEqual({
      status: 'error',
      text: 'A question from this account is still waiting for its answer.',
    })
    refused(429, 'the assistant is busy', 'ask_busy_router', 5)
    await store.ask(cfg)
    expect(store.outcome).toEqual({
      status: 'error',
      text: 'The assistant is busy with other questions. Try again shortly.',
    })
    refused(429, 'a rule review is already running', 'review_busy', 5)
    await store.ask(cfg)
    expect(store.outcome).toEqual({
      status: 'error',
      text: 'A rule review is already running. Try again in a moment.',
    })
    refused(429, 'a draft risk check is already running', 'risks_busy', 5)
    await store.ask(cfg)
    expect(store.outcome).toEqual({
      status: 'error',
      text: 'A risk check is already running. Try again in a moment.',
    })
    refused(400, 'the question must be 1 to 1000 characters')
    await store.ask(cfg)
    expect(store.outcome).toEqual({
      status: 'error',
      text: 'The question must be 1 to 1000 characters.',
    })
  })

  it('hands back the new preview of a stale one and sends nothing more', async () => {
    const stale = new ApiError(409, 'what would be sent has changed', [], 'stale_preview')
    stale.body = {
      error: 'x',
      code: 'stale_preview',
      preview: { text: 'new', hash: 'h2', truncated: false },
    }
    vi.spyOn(api.ai, 'ask').mockRejectedValue(stale)
    const store = asking()
    expect(await store.ask(cfg, 'h1')).toMatchObject({ hash: 'h2', text: 'new' })
    expect(store.outcome).toBeNull()
  })

  it('leaves the outcome alone when the request was aborted', async () => {
    const control = new AbortController()
    vi.spyOn(api.ai, 'ask').mockImplementation(() => {
      control.abort()
      return Promise.reject(new DOMException('aborted', 'AbortError'))
    })
    const store = asking()
    expect(await store.ask(cfg, undefined, control.signal)).toBeNull()
    expect(store.outcome).toBeNull()
  })

  it('goes back to the question, which stays', async () => {
    vi.spyOn(api.ai, 'ask').mockResolvedValue(proposal())
    const store = asking()
    await store.ask(cfg)
    store.clearOutcome()
    expect(store.outcome).toBeNull()
    expect(store.items).toEqual([])
    expect(store.question).toBe('let lan reach the printers')
  })

  /** Puts an item into the draft the way its editor does, and tells the store. */
  function add(store: ReturnType<typeof useAiStore>, index: number, saved: Alias | Rule) {
    const config = useConfigStore()
    if (must(store.items[index]).kind === 'alias') config.upsertAlias(saved as Alias)
    else config.upsertRule(saved as Rule)
    store.markAdded(index, saved)
  }

  function draftWith(aliases: Alias[] = [], rules: Rule[] = []) {
    const config = useConfigStore()
    config.replaceDraft(fixture<Config>({ version: 3, zones: [{ name: 'lan' }], aliases, rules }))
    return config
  }

  it('keeps a rule waiting for the alias it needs until the draft holds that alias', async () => {
    vi.spyOn(api.ai, 'ask').mockResolvedValue(proposal())
    const config = draftWith()
    const store = asking()
    await store.ask(cfg)
    expect(store.blockedBy(must(store.items[0]))).toEqual([])
    expect(store.blockedBy(must(store.items[1]))).toEqual(['printers'])
    add(store, 0, alias('printers'))
    expect(store.isAdded(must(store.items[0]))).toBe(true)
    expect(store.blockedBy(must(store.items[1]))).toEqual([])

    // The proposal outlives the dialog: an alias taken out of the draft holds the rule again.
    config.aliases.splice(0)
    expect(store.isAdded(must(store.items[0]))).toBe(false)
    expect(store.blockedBy(must(store.items[1]))).toEqual(['printers'])
  })

  it('does not hold a rule for an alias the draft already had, until it is gone', async () => {
    vi.spyOn(api.ai, 'ask').mockResolvedValue(
      proposal({ items: [{ kind: 'rule', value: toAlias('existing'), flags: [], invented: [] }] }),
    )
    const config = draftWith([alias('existing')])
    const store = asking()
    await store.ask(cfg)
    expect(store.blockedBy(must(store.items[0]))).toEqual([])
    config.aliases.splice(0)
    expect(store.blockedBy(must(store.items[0]))).toEqual(['existing'])
  })

  it('reads "added" from the draft, for every kind', async () => {
    vi.spyOn(api.ai, 'ask').mockResolvedValue(proposal())
    const config = draftWith()
    const store = asking()
    await store.ask(cfg)
    add(store, 0, alias('printers'))
    add(store, 1, { ...toAlias('printers'), id: 'r9' })
    expect(store.items.map((i) => store.isAdded(i))).toEqual([true, true])
    config.removeRule('r9')
    expect(store.isAdded(must(store.items[1]))).toBe(false)
  })

  // The user may rename the alias in its editor; the rule still to come
  // follows it, by the name the model gave it.
  it('carries a renamed alias into the rules not yet added', async () => {
    vi.spyOn(api.ai, 'ask').mockResolvedValue(
      proposal({
        explanation: 'Lets lan reach printers.',
        items: [
          { kind: 'rule', value: toAlias('printers'), flags: [], invented: [] },
          { kind: 'alias', value: alias('printers'), flags: [], invented: [] },
          {
            kind: 'rule',
            value: {
              ...toAlias('printers'),
              source: { alias: 'printers' },
              description: 'To printers',
            },
            flags: [],
            invented: [],
          },
        ],
      }),
    )
    draftWith()
    const store = asking()
    await store.ask(cfg)
    add(store, 0, { ...toAlias('printers'), id: 'r1' })
    add(store, 1, alias('lan_printers'))
    expect((must(store.items[0]).value as Rule).destination.alias).toBe('printers')
    const later = must(store.items[2]).value as Rule
    expect(later.destination.alias).toBe('lan_printers')
    expect(later.source.alias).toBe('lan_printers')
    expect(store.blockedBy(must(store.items[2]))).toEqual([])
  })

  // The model's own words are its words: only the fields that name the alias move.
  it('rewrites no prose and no rule that does not name the alias', async () => {
    vi.spyOn(api.ai, 'ask').mockResolvedValue(
      proposal({
        explanation: 'Lets lan reach the printers.',
        warnings: ['The printers are open to lan.'],
        items: [
          { kind: 'alias', value: alias('printers'), flags: [], invented: [] },
          {
            kind: 'rule',
            value: { ...toAlias('printers'), description: 'To the printers' },
            flags: [],
            invented: [],
          },
          {
            kind: 'rule',
            value: { ...toAlias('cameras'), description: 'The printers are off limits' },
            flags: [],
            invented: [],
          },
        ],
      }),
    )
    draftWith([alias('cameras')])
    const store = asking()
    await store.ask(cfg)
    add(store, 0, alias('lan_printers'))
    const named = must(store.items[1]).value as Rule
    expect(named.destination.alias).toBe('lan_printers')
    expect(named.description).toBe('To the printers')
    const other = must(store.items[2]).value as Rule
    expect(other.destination.alias).toBe('cameras')
    expect(other.description).toBe('The printers are off limits')
    expect(must(store.outcome)).toMatchObject({
      explanation: 'Lets lan reach the printers.',
      warnings: ['The printers are open to lan.'],
    })
  })

  describe('an alias renamed on the Aliases page after it was added', () => {
    async function added() {
      vi.spyOn(api.ai, 'ask').mockResolvedValue(
        proposal({
          items: [
            { kind: 'alias', value: alias('printers'), flags: [], invented: [] },
            { kind: 'rule', value: toAlias('printers'), flags: [], invented: [] },
          ],
        }),
      )
      const config = draftWith()
      const store = asking()
      await store.ask(cfg)
      add(store, 0, alias('printers'))
      return { config, store }
    }

    it('is still the one that was added, and is not offered again', async () => {
      const { config, store } = await added()
      config.upsertAlias(alias('office'), 'printers')
      expect(store.isAdded(must(store.items[0]))).toBe(true)
      expect((must(store.items[0]).value as Alias).name).toBe('office')
    })

    it('takes the rules still to come to the new name', async () => {
      const { config, store } = await added()
      config.upsertAlias(alias('office'), 'printers')
      expect((must(store.items[1]).value as Rule).destination.alias).toBe('office')
      expect(store.blockedBy(must(store.items[1]))).toEqual([])
    })

    it('is not taken for another alias when the old name goes to a new one', async () => {
      const { config, store } = await added()
      config.upsertAlias(alias('office'), 'printers')
      config.upsertAlias(alias('printers'))
      expect(store.isAdded(must(store.items[0]))).toBe(true)
      expect((must(store.items[0]).value as Alias).name).toBe('office')
    })

    it('leaves the item alone when the draft did not hold it', async () => {
      const { config, store } = await added()
      config.removeAlias('printers')
      config.upsertAlias(alias('other'))
      config.upsertAlias(alias('renamed'), 'other')
      expect(store.isAdded(must(store.items[0]))).toBe(false)
      expect((must(store.items[0]).value as Alias).name).toBe('printers')
    })
  })

  it('follows no alias after the rule editor pointed the rule at another', async () => {
    vi.spyOn(api.ai, 'ask').mockResolvedValue(
      proposal({
        items: [
          { kind: 'alias', value: alias('printers'), flags: [], invented: [] },
          { kind: 'rule', value: toAlias('printers'), flags: [], invented: [] },
        ],
      }),
    )
    const config = draftWith([alias('existing')])
    const store = asking()
    await store.ask(cfg)
    add(store, 0, alias('printers'))
    add(store, 1, { ...toAlias('existing'), id: 'r7' })
    config.removeRule('r7')
    config.upsertAlias(alias('office'), 'printers')
    expect((must(store.items[1]).value as Rule).destination.alias).toBe('existing')
    expect(store.blockedBy(must(store.items[1]))).toEqual([])
  })

  // The name is the alias's identity in the draft, so it goes to the one saved under it last.
  it('does not count a deleted alias as added when a sibling is saved under its name', async () => {
    vi.spyOn(api.ai, 'ask').mockResolvedValue(
      proposal({
        items: [
          { kind: 'alias', value: alias('alpha'), flags: [], invented: [] },
          { kind: 'alias', value: alias('beta'), flags: [], invented: [] },
          { kind: 'rule', value: toAlias('alpha'), flags: [], invented: [] },
        ],
      }),
    )
    const config = draftWith()
    const store = asking()
    await store.ask(cfg)
    add(store, 0, alias('alpha'))
    config.removeAlias('alpha')
    expect(store.isAdded(must(store.items[0]))).toBe(false)
    add(store, 1, alias('alpha'))
    expect(store.isAdded(must(store.items[1]))).toBe(true)
    expect(store.isAdded(must(store.items[0]))).toBe(false)
    expect(store.blockedBy(must(store.items[2]))).toEqual(['alpha'])
  })

  // Naming one alias what another proposed alias is called must not take that
  // other alias's rule with it.
  it('keeps each rule on its own alias when one is renamed to the name of another', async () => {
    vi.spyOn(api.ai, 'ask').mockResolvedValue(
      proposal({
        items: [
          { kind: 'alias', value: alias('a'), flags: [], invented: [] },
          {
            kind: 'alias',
            value: { ...alias('b'), entries: ['192.0.2.20'] },
            flags: [],
            invented: [],
          },
          { kind: 'rule', value: toAlias('a'), flags: [], invented: [] },
          { kind: 'rule', value: toAlias('b'), flags: [], invented: [] },
        ],
      }),
    )
    draftWith()
    const store = asking()
    await store.ask(cfg)
    const names = () => store.items.slice(2).map((i) => (i.value as Rule).destination.alias)

    add(store, 0, alias('b'))
    expect(names()).toEqual(['b', 'b'])
    // The first rule has its alias in the draft; the second still waits for its own.
    expect(store.blockedBy(must(store.items[2]))).toEqual([])
    expect(store.blockedBy(must(store.items[3]))).toEqual(['b'])

    add(store, 1, { ...alias('b'), name: 'c', entries: ['192.0.2.20'] })
    expect(names()).toEqual(['b', 'c'])
    expect(store.blockedBy(must(store.items[3]))).toEqual([])
  })

  // First match wins, so rules proposed for one place keep their order
  // whichever the person reviews first.
  it('puts rules proposed for the same place in the order they were proposed', async () => {
    const rules = (place: string) => [
      {
        kind: 'rule',
        value: { ...toAlias('x'), description: 'one', destination: {} },
        placeAfter: place,
        flags: [],
        invented: [],
      },
      {
        kind: 'rule',
        value: { ...toAlias('x'), description: 'two', destination: {} },
        placeAfter: place,
        flags: [],
        invented: [],
      },
      {
        kind: 'rule',
        value: { ...toAlias('x'), description: 'three', destination: {} },
        placeAfter: place,
        flags: [],
        invented: [],
      },
    ]
    for (const place of ['top', 'r1', '']) {
      for (const order of [
        [0, 1, 2],
        [2, 1, 0],
        [1, 0, 2],
      ]) {
        setActivePinia(createPinia())
        const config = draftWith(
          [],
          [
            { ...toAlias('x'), id: 'r1', description: 'old', destination: {} },
            { ...toAlias('x'), id: 'r2', description: 'last', destination: {} },
          ],
        )
        vi.spyOn(api.ai, 'ask').mockResolvedValue(proposal({ items: rules(place) }))
        const store = asking()
        await store.ask(cfg)
        for (const i of order) {
          const after = store.placementFor(i)
          const saved = { ...(must(store.items[i]).value as Rule), id: `n${i}` }
          config.insertRuleAfter(saved, after === '' ? 'gone' : after)
          store.markAdded(i, saved)
        }
        const got = config.rules.map((r) => r.description)
        const proposed = got.filter((d) => ['one', 'two', 'three'].includes(d ?? ''))
        expect(proposed, `${place} ${order.join()}`).toEqual(['one', 'two', 'three'])
        const at = got.indexOf('one')
        if (place === 'top') expect(at).toBe(0)
        if (place === 'r1') expect(at).toBe(1)
        if (place === '') expect(got.slice(-3)).toEqual(['one', 'two', 'three'])
      }
    }
  })

  // A rule whose anchor left the draft goes where a missing anchor goes, the end, and
  // pairs only with rules that named the same anchor.
  it('pairs a rule whose anchor is gone only with rules that named that anchor', async () => {
    const item = (placeAfter: string, description: string) => ({
      kind: 'rule',
      value: { ...toAlias('x'), description, destination: {} },
      placeAfter,
      flags: [],
      invented: [],
    })
    vi.spyOn(api.ai, 'ask').mockResolvedValue(
      proposal({ items: [item('gone', 'one'), item('gone', 'two')] }),
    )
    const config = draftWith(
      [],
      [{ ...toAlias('x'), id: 'r1', description: 'old', destination: {} }],
    )
    const store = asking()
    await store.ask(cfg)
    for (const i of [1, 0]) {
      const after = store.placementFor(i)
      const saved = { ...(must(store.items[i]).value as Rule), id: `n${i}` }
      config.insertRuleAfter(saved, after)
      store.markAdded(i, saved)
    }
    expect(config.rules.map((r) => r.description)).toEqual(['old', 'one', 'two'])
  })

  // The rule added after r1 sits at the top once r1 is deleted, which is not the end.
  it('never puts a rule for the end beside one whose anchor was deleted', async () => {
    const item = (placeAfter: string, description: string) => ({
      kind: 'rule',
      value: { ...toAlias('x'), description, destination: {} },
      placeAfter,
      flags: [],
      invented: [],
    })
    vi.spyOn(api.ai, 'ask').mockResolvedValue(
      proposal({ items: [item('r1', 'printer'), item('', 'catch-all')] }),
    )
    const config = draftWith(
      [],
      ['r1', 'r2', 'r3'].map((id) => ({ ...toAlias('x'), id, description: id, destination: {} })),
    )
    const store = asking()
    await store.ask(cfg)
    const first = { ...(must(store.items[0]).value as Rule), id: 'n0' }
    config.insertRuleAfter(first, store.placementFor(0))
    store.markAdded(0, first)
    config.removeRule('r1')
    expect(store.placing(1)).toEqual({ after: '', mate: null })
    expect(store.placing(0)).toEqual({ after: 'r1', mate: null })
  })

  it('says whether the place is beside a rule from the same answer, in both orders', async () => {
    const item = (description: string) => ({
      kind: 'rule',
      value: { ...toAlias('x'), description, destination: {} },
      placeAfter: 'top',
      flags: [],
      invented: [],
    })
    vi.spyOn(api.ai, 'ask').mockResolvedValue(proposal({ items: [item('one'), item('two')] }))
    const config = draftWith(
      [],
      [{ ...toAlias('x'), id: 'r1', description: 'old', destination: {} }],
    )
    const store = asking()
    await store.ask(cfg)
    expect(store.placing(0)).toEqual({ after: 'top', mate: null })
    expect(store.placing(1)).toEqual({ after: 'top', mate: null })

    const second = { ...(must(store.items[1]).value as Rule), id: 'n1' }
    config.insertRuleAfter(second, 'top')
    store.markAdded(1, second)
    expect(store.placing(0)).toEqual({ after: 'top', mate: 'below' })

    config.removeRule('n1')
    const first = { ...(must(store.items[0]).value as Rule), id: 'n0' }
    config.insertRuleAfter(first, 'top')
    store.markAdded(0, first)
    expect(store.placing(1)).toEqual({ after: 'n0', mate: 'above' })
    expect(store.placementFor(1)).toBe('n0')
  })

  it('leaves a rule where the reply put it when no rule beside it is in the draft', async () => {
    vi.spyOn(api.ai, 'ask').mockResolvedValue(
      proposal({
        items: [
          { kind: 'rule', value: toAlias('x'), placeAfter: 'top', flags: [], invented: [] },
          {
            kind: 'rule',
            value: { ...toAlias('x'), zone: 'wan' },
            placeAfter: 'top',
            flags: [],
            invented: [],
          },
        ],
      }),
    )
    draftWith()
    const store = asking()
    await store.ask(cfg)
    expect(store.placementFor(0)).toBe('top')
    expect(store.placementFor(1)).toBe('top')
  })

  it('forgets the question and the proposal on reset', async () => {
    vi.spyOn(api.ai, 'ask').mockResolvedValue(proposal())
    const store = asking()
    await store.ask(cfg)
    store.reset()
    expect(store.question).toBe('')
    expect(store.outcome).toBeNull()
    expect(store.items).toEqual([])
  })
})

describe('AI store, status report summaries', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.restoreAllMocks()
  })

  it('has summaries in effect only when the router says so', async () => {
    const ai = useAiStore()
    expect(ai.reportReady).toBe(false)
    vi.spyOn(api.ai, 'settings').mockResolvedValue(reply({ enabled: true, ready: true }))
    await ai.loadSettings()
    expect(ai.reportReady).toBe(false)
    vi.spyOn(api.ai, 'settings').mockResolvedValue(
      reply({ enabled: true, ready: true, report: true, reportReady: true }),
    )
    await ai.loadSettings()
    expect(ai.reportReady).toBe(true)
    ai.reset()
    expect(ai.reportReady).toBe(false)
  })

  it('sends the report switch with a save, beside the stamp it read', async () => {
    const ai = useAiStore()
    vi.spyOn(api.ai, 'settings').mockResolvedValue(reply())
    await ai.loadSettings()
    const put = vi
      .spyOn(api.ai, 'saveSettings')
      .mockResolvedValue(reply({ report: true, updated: 'T2' }))
    vi.spyOn(api.ai, 'models').mockResolvedValue(list)
    await ai.save({ enabled: false, model: 'acme/model-a', report: true })
    expect(put).toHaveBeenCalledWith({
      enabled: false,
      model: 'acme/model-a',
      report: true,
      endpoint: 'https://api.example.com/v1',
      basedOn: '2026-12-10T09:00:00Z',
    })
    expect(ai.settings?.report).toBe(true)
  })

  it.each([
    ['timeout', 'The summary could not be made. The endpoint did not answer in time.'],
    ['quota', 'The summary could not be made. The endpoint says the account is out of credit.'],
    ['bad_reply', "The summary could not be made. The model's answer could not be used."],
    [
      'truncated_reply',
      'The summary could not be made. The model ran out of room before it finished.',
    ],
    ['something_new', 'The summary could not be made. The reason is not known.'],
  ])('says why a summary failed with %s in one sentence', (reason, text) => {
    expect(summaryFailure(reason)).toBe(text)
  })

  it('has a sentence for every reason the router names', () => {
    const reasons = [
      'auth',
      'quota',
      'upstream',
      'timeout',
      'model_unavailable',
      'too_large',
      'request_refused',
      'endpoint_refused',
      'unknown_host',
      'canceled',
      'refused',
      'truncated_reply',
      'bad_reply',
    ]
    for (const reason of reasons) {
      expect(summaryFailure(reason)).not.toContain('not known')
    }
  })

  it('words a refused summary by its code, and points at an administrator where one must act', () => {
    const refused = (status: number, code: string, retryAfter = 0) => {
      const e = new ApiError(status, 'router words', [], code)
      e.retryAfter = retryAfter
      return summaryRefusal(e)
    }
    expect(refused(409, 'ai_off')).toBe(OFF_TEXT)
    expect(refused(409, 'not_set_up')).toBe(
      'The AI assistant is not set up. An administrator can finish it under System › General.',
    )
    expect(refused(409, 'report_ai_off')).toBe(
      'Status report summaries are turned off. An administrator can turn them on under System › General.',
    )
    expect(refused(429, 'summary_busy')).toBe('A summary of this report is already being made.')
    expect(refused(404, 'not_found')).toBe('That report is no longer kept.')
    expect(refused(429, 'rate_limited', 90)).toBe(
      'Too many summaries, or the assistant is busy. Try again in 2 minutes.',
    )
    expect(refused(429, 'rate_limited')).toBe(
      'Too many summaries, or the assistant is busy. Try again in a minute.',
    )
    expect(refused(503, 'unavailable')).toBe('Router words.')
  })
})

describe('AI store, firewall log lines', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.restoreAllMocks()
  })

  it('exposes logsReady only when the router says so, independent of reportReady', async () => {
    const ai = useAiStore()
    expect(ai.logsReady).toBe(false)
    vi.spyOn(api.ai, 'settings').mockResolvedValue(
      reply({ enabled: true, ready: true, report: true, reportReady: true }),
    )
    await ai.loadSettings()
    expect(ai.reportReady).toBe(true)
    expect(ai.logsReady).toBe(false)

    vi.spyOn(api.ai, 'settings').mockResolvedValue(
      reply({ enabled: true, ready: true, sendLogs: true, logsReady: true }),
    )
    await ai.loadSettings()
    expect(ai.reportReady).toBe(false)
    expect(ai.logsReady).toBe(true)

    ai.reset()
    expect(ai.logsReady).toBe(false)
  })

  it('sends the sendLogs switch with a save, beside the stamp it read', async () => {
    const ai = useAiStore()
    vi.spyOn(api.ai, 'settings').mockResolvedValue(reply())
    await ai.loadSettings()
    const put = vi
      .spyOn(api.ai, 'saveSettings')
      .mockResolvedValue(reply({ sendLogs: true, updated: 'T2' }))
    vi.spyOn(api.ai, 'models').mockResolvedValue(list)
    await ai.save({ enabled: false, model: 'acme/model-a', sendLogs: true })
    expect(put).toHaveBeenCalledWith({
      enabled: false,
      model: 'acme/model-a',
      sendLogs: true,
      endpoint: 'https://api.example.com/v1',
      basedOn: '2026-12-10T09:00:00Z',
    })
    expect(ai.settings?.sendLogs).toBe(true)
  })
})
