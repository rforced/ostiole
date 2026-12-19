import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { defineComponent, h, nextTick } from 'vue'

import { ApiError, api } from '@/lib/api'
import type { AiExplainReply, AiPreviewReply, AiSettingsReply, Config } from '@/lib/types.gen'
import { useAiStore } from '@/stores/ai'
import {
  logTargetKey,
  useAiExplainStore,
  useCanExplain,
  useCanExplainLogs,
} from '@/stores/aiExplain'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { emptyConfig, rule, sessionOf } from '@/test/fixtures'

const explained = (over: Partial<AiExplainReply> = {}): AiExplainReply => ({
  status: 'explained',
  model: 'acme/model-a',
  truncated: false,
  cut: false,
  summary: 'Lets lan reach the web.',
  points: [{ kind: 'rule', ref: 'r1', text: 'Matches port 443.' }],
  caveats: ['The alias is not in the context.'],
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
  text: 'System:\nrules\n\nUser:\n{}',
  hash: 'h1',
  truncated: false,
  ...over,
})

function setup() {
  setActivePinia(createPinia())
  const config = useConfigStore()
  const cfg = { ...emptyConfig(), rules: [rule({ id: 'r1', zone: 'lan' })] }
  config.saved = cfg
  config.replaceDraft(cfg)
  useAuthStore().user = sessionOf({ username: 'op', role: 'operator' })
  return { config, store: useAiExplainStore() }
}

describe('AI explain store', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
  })

  it('sends the draft with the kind and the target, and no target for the system rules', async () => {
    const { config, store } = setup()
    const previewed = vi.spyOn(api.ai, 'explainPreview').mockResolvedValue(preview())
    const asked = vi.spyOn(api.ai, 'explain').mockResolvedValue(explained())

    await store.preview('rule', 'r1')
    expect(previewed).toHaveBeenLastCalledWith(
      { kind: 'rule', config: config.draft, target: 'r1' },
      undefined,
    )
    expect(store.previewOf('rule', 'r1')).toEqual(preview())
    expect(store.previewOf('rule', 'r2')).toBeNull()
    store.hidePreview('rule', 'r1')
    expect(store.previewOf('rule', 'r1')).toBeNull()
    await store.explain('rule', 'r1', 'h1')
    expect(asked).toHaveBeenLastCalledWith(
      { kind: 'rule', config: config.draft, target: 'r1', previewHash: 'h1' },
      undefined,
    )
    await store.explain('system')
    expect(asked).toHaveBeenLastCalledWith({ kind: 'system', config: config.draft }, undefined)
    await store.preview('draft')
    expect(previewed).toHaveBeenLastCalledWith({ kind: 'draft', config: config.draft }, undefined)
    await store.explain('draft', '', 'h2')
    expect(asked).toHaveBeenLastCalledWith(
      { kind: 'draft', config: config.draft, previewHash: 'h2' },
      undefined,
    )
    expect(store.outcome('draft')?.status).toBe('explained')
  })

  it('sends nothing until asked to', () => {
    const { store } = setup()
    const previewed = vi.spyOn(api.ai, 'explainPreview')
    const asked = vi.spyOn(api.ai, 'explain')
    expect(store.outcome('rule', 'r1')).toBeNull()
    expect(previewed).not.toHaveBeenCalled()
    expect(asked).not.toHaveBeenCalled()
  })

  it('keeps an explanation per item', async () => {
    const { store } = setup()
    vi.spyOn(api.ai, 'explain')
      .mockResolvedValueOnce(explained({ summary: 'one' }))
      .mockResolvedValueOnce(explained({ summary: 'two' }))
    await store.explain('rule', 'r1')
    await store.explain('alias', 'servers')
    expect(store.outcome('rule', 'r1')).toMatchObject({ status: 'explained', summary: 'one' })
    expect(store.outcome('alias', 'servers')).toMatchObject({ summary: 'two' })
    store.forget('rule', 'r1')
    expect(store.outcome('rule', 'r1')).toBeNull()
    expect(store.outcome('alias', 'servers')).not.toBeNull()
  })

  it('treats a missing list as an empty one', async () => {
    const { store } = setup()
    vi.spyOn(api.ai, 'explain').mockResolvedValue(
      explained({ points: null, caveats: null, suggestions: null, usage: undefined }),
    )
    await store.explain('system')
    expect(store.outcome('system')).toMatchObject({ points: [], caveats: [], suggestions: [] })
  })

  it("keeps the model's suggestions apart from its points", async () => {
    const { store } = setup()
    vi.spyOn(api.ai, 'explain').mockResolvedValue(
      explained({ suggestions: [{ kind: 'rule', ref: 'r1', text: 'Narrow its source.' }] }),
    )
    await store.explain('rule', 'r1')
    expect(store.outcome('rule', 'r1')).toMatchObject({
      points: [{ kind: 'rule', ref: 'r1', text: 'Matches port 443.' }],
      suggestions: [{ kind: 'rule', ref: 'r1', text: 'Narrow its source.' }],
    })
  })

  it('says why a reply could not be used, in one sentence each', async () => {
    const { store } = setup()
    const asked = vi.spyOn(api.ai, 'explain')
    for (const [reason, text] of [
      ['refused', "The model's provider declined to answer."],
      ['truncated_reply', 'The model ran out of room before it finished.'],
      ['bad_reply', "The model's answer could not be read."],
    ] as const) {
      asked.mockResolvedValueOnce(explained({ status: 'failed', reason, summary: '' }))
      await store.explain('system')
      expect(store.outcome('system')).toEqual({
        status: 'failed',
        text: `The explanation could not be made. ${text}`,
        facts: [],
      })
    }
  })

  it('says what a refusal means', async () => {
    const { store } = setup()
    const asked = vi.spyOn(api.ai, 'explain')
    const refuse = async (kind: 'rule' | 'alias' | 'system' | 'draft', e: ApiError) => {
      const target = kind === 'system' || kind === 'draft' ? '' : 'x'
      asked.mockRejectedValueOnce(e)
      await store.explain(kind, target)
      const o = store.outcome(kind, target)
      return o?.status === 'failed' ? o.text : ''
    }
    expect(await refuse('rule', new ApiError(404, 'no', [], 'no_such_item'))).toBe(
      'That rule is not in the draft.',
    )
    expect(await refuse('alias', new ApiError(404, 'no', [], 'no_such_item'))).toBe(
      'That alias is not in the draft.',
    )
    expect(await refuse('system', new ApiError(422, 'invalid', [], ''))).toBe(
      'The draft does not pass the router checks yet, so the system rules cannot be explained.',
    )
    expect(await refuse('draft', new ApiError(422, 'invalid', [], ''))).toBe(
      'The draft does not pass the router checks yet, so it cannot be explained.',
    )
    expect(await refuse('draft', new ApiError(400, 'nothing', [], 'nothing_to_explain'))).toBe(
      'Nothing here can be sent. The draft changes only values that never leave the router, such as a password or a key.',
    )
    expect(await refuse('rule', new ApiError(409, 'off', [], 'ai_off'))).toBe(
      'The AI assistant is turned off.',
    )
    expect(await refuse('rule', new ApiError(429, 'busy', [], 'ask_busy'))).toBe(
      'A question from this account is still waiting for its answer.',
    )
    expect(await refuse('rule', new ApiError(502, 'the endpoint did not answer', [], 'x'))).toBe(
      'The endpoint did not answer.',
    )
    expect(await refuse('rule', new ApiError(502, 'x', [], 'timeout'))).toBe(
      'The endpoint did not answer in time.',
    )
  })

  it('hands back the new text when what would be sent has changed, and keeps no result', async () => {
    const { store } = setup()
    const err = new ApiError(409, 'changed', [], 'stale_preview')
    err.body = { error: 'changed', code: 'stale_preview', preview: preview({ hash: 'h2' }) }
    vi.spyOn(api.ai, 'explain').mockRejectedValue(err)
    expect(await store.explain('rule', 'r1', 'h1')).toMatchObject({ hash: 'h2' })
    expect(store.outcome('rule', 'r1')).toBeNull()
    expect(store.previewOf('rule', 'r1')).toMatchObject({ hash: 'h2' })
  })

  it('records a failure for a stale answer that carries no new text', async () => {
    const { store } = setup()
    const asked = vi.spyOn(api.ai, 'explain')
    for (const body of [null, {}, { code: 'stale_preview' }]) {
      const err = new ApiError(
        409,
        'what would be sent has changed since the preview',
        [],
        'stale_preview',
      )
      err.body = body
      asked.mockRejectedValueOnce(err)
      expect(await store.explain('rule', 'r1', 'h1')).toBeNull()
      expect(store.outcome('rule', 'r1')).toEqual({
        status: 'failed',
        text: 'What would be sent changed since you read it. Read the new text, then explain again.',
        facts: [],
      })
      store.forget('rule', 'r1')
    }
  })

  it('keeps the notes of the router apart from the model text, on a failure too', async () => {
    const { store } = setup()
    const asked = vi.spyOn(api.ai, 'explain')
    asked.mockResolvedValueOnce(
      withFacts(explained(), ['2 values of this item could not be read.']),
    )
    await store.explain('rule', 'r1')
    expect(store.outcome('rule', 'r1')).toMatchObject({
      status: 'explained',
      facts: ['2 values of this item could not be read.'],
      caveats: ['The alias is not in the context.'],
    })
    asked.mockResolvedValueOnce(
      withFacts(explained({ status: 'failed', reason: 'bad_reply', summary: '' }), [
        '2 values of this item could not be read.',
      ]),
    )
    await store.explain('alias', 'a')
    expect(store.outcome('alias', 'a')).toMatchObject({
      status: 'failed',
      facts: ['2 values of this item could not be read.'],
    })
  })

  it('keeps no notes for a reply from a router that sends none', async () => {
    const { store } = setup()
    vi.spyOn(api.ai, 'explain').mockResolvedValue(explained())
    await store.explain('rule', 'r1')
    expect(store.outcome('rule', 'r1')).toMatchObject({ facts: [] })
  })

  it('says a failed preview in one sentence, and nothing for one that was stopped or outlived its draft', async () => {
    const { config, store } = setup()
    const previewed = vi.spyOn(api.ai, 'explainPreview')
    previewed.mockRejectedValueOnce(new ApiError(409, 'off', [], 'ai_off'))
    await expect(store.preview('rule', 'r1')).rejects.toThrow('The AI assistant is turned off.')
    previewed.mockRejectedValueOnce(new ApiError(404, 'no', [], 'no_such_item'))
    await expect(store.preview('rule', 'r1')).rejects.toThrow('That rule is not in the draft.')
    previewed.mockRejectedValueOnce(new TypeError('failed to fetch'))
    await expect(store.preview('rule', 'r1')).rejects.toThrow('Failed to fetch.')

    const stop = new AbortController()
    previewed.mockImplementationOnce(() => {
      stop.abort()
      return Promise.reject(new DOMException('aborted', 'AbortError'))
    })
    await expect(store.preview('rule', 'r1', stop.signal)).resolves.toBeUndefined()

    let fail: (e: Error) => void = () => {}
    previewed.mockReturnValueOnce(new Promise((_, reject) => (fail = reject)))
    const late = store.preview('rule', 'r1')
    config.upsertRule({ ...rule({ id: 'r1', zone: 'lan' }), description: 'edited' })
    await nextTick()
    fail(new ApiError(409, 'off', [], 'ai_off'))
    await expect(late).resolves.toBeUndefined()
    expect(store.previewOf('rule', 'r1')).toBeNull()
  })

  it('keeps no preview that came for an older draft, and drops the one it holds', async () => {
    const { config, store } = setup()
    let answer: (r: AiPreviewReply) => void = () => {}
    vi.spyOn(api.ai, 'explainPreview').mockReturnValueOnce(new Promise((r) => (answer = r)))
    const reading = store.preview('rule', 'r1')
    config.upsertRule({ ...rule({ id: 'r1', zone: 'lan' }), description: 'edited meanwhile' })
    await nextTick()
    answer(preview())
    await reading
    expect(store.previewOf('rule', 'r1')).toBeNull()

    vi.spyOn(api.ai, 'explainPreview').mockResolvedValue(preview())
    await store.preview('rule', 'r1')
    expect(store.previewOf('rule', 'r1')).not.toBeNull()
    config.upsertRule({ ...rule({ id: 'r1', zone: 'lan' }), description: 'edited again' })
    await nextTick()
    expect(store.previewOf('rule', 'r1')).toBeNull()
  })

  it('keeps no stale answer that came for an older draft', async () => {
    const { config, store } = setup()
    const err = new ApiError(409, 'changed', [], 'stale_preview')
    err.body = { error: 'changed', code: 'stale_preview', preview: preview({ hash: 'h2' }) }
    let fail: (e: Error) => void = () => {}
    vi.spyOn(api.ai, 'explain').mockReturnValue(new Promise((_, reject) => (fail = reject)))
    const asking = store.explain('rule', 'r1', 'h1')
    config.upsertRule({ ...rule({ id: 'r1', zone: 'lan' }), description: 'edited meanwhile' })
    await nextTick()
    fail(err)
    expect(await asking).toBeNull()
    expect(store.previewOf('rule', 'r1')).toBeNull()
    expect(store.outcome('rule', 'r1')).toBeNull()
  })

  it('keeps no answer for a session that ended, even when the next one loads the same draft', async () => {
    const { store } = setup()
    const auth = useAuthStore()
    let answer: (r: AiExplainReply) => void = () => {}
    vi.spyOn(api.ai, 'explain').mockReturnValue(new Promise((r) => (answer = r)))
    const asking = store.explain('rule', 'r1')
    auth.user = null
    await nextTick()
    auth.user = sessionOf({ username: 'other', role: 'operator' })
    await nextTick()
    answer(explained())
    await asking
    expect(store.outcome('rule', 'r1')).toBeNull()
  })

  it('drops what it has when the account or its role changes, with no sign-out between', async () => {
    const { store } = setup()
    const auth = useAuthStore()
    vi.spyOn(api.ai, 'explain').mockResolvedValue(explained())
    await store.explain('rule', 'r1')
    auth.user = sessionOf({ username: 'op', role: 'operator' })
    await nextTick()
    expect(store.outcome('rule', 'r1')).not.toBeNull()

    auth.user = sessionOf({ username: 'op', role: 'viewer' })
    await nextTick()
    expect(store.outcome('rule', 'r1')).toBeNull()

    await store.explain('rule', 'r1')
    auth.user = sessionOf({ username: 'sam', role: 'viewer' })
    await nextTick()
    expect(store.outcome('rule', 'r1')).toBeNull()
  })

  it('drops everything when asked to', async () => {
    const { store } = setup()
    vi.spyOn(api.ai, 'explain').mockResolvedValue(explained())
    vi.spyOn(api.ai, 'explainPreview').mockResolvedValue(preview())
    await store.explain('rule', 'r1')
    await store.preview('rule', 'r1')
    const before = store.generation
    store.reset()
    expect(store.outcome('rule', 'r1')).toBeNull()
    expect(store.previewOf('rule', 'r1')).toBeNull()
    expect(store.generation).toBeGreaterThan(before)
  })

  it('leaves everything as it was for a request that was stopped', async () => {
    const { store } = setup()
    const stop = new AbortController()
    vi.spyOn(api.ai, 'explain').mockImplementation(() => {
      stop.abort()
      return Promise.reject(new DOMException('aborted', 'AbortError'))
    })
    expect(await store.explain('rule', 'r1', undefined, stop.signal)).toBeNull()
    expect(store.outcome('rule', 'r1')).toBeNull()
  })

  it('drops what it has when the draft changes', async () => {
    const { config, store } = setup()
    vi.spyOn(api.ai, 'explain').mockResolvedValue(explained())
    await store.explain('rule', 'r1')
    const before = store.generation
    expect(store.outcome('rule', 'r1')).not.toBeNull()

    config.upsertRule({ ...rule({ id: 'r1', zone: 'lan' }), description: 'now different' })
    await nextTick()
    expect(store.outcome('rule', 'r1')).toBeNull()
    expect(store.generation).toBeGreaterThan(before)
  })

  it('keeps what it has when the draft is only rebuilt in another key order', async () => {
    const { config, store } = setup()
    vi.spyOn(api.ai, 'explain').mockResolvedValue(explained())
    await store.explain('rule', 'r1')
    const draft = config.draft
    if (!draft) throw new Error('no draft')
    const reversed = JSON.parse(
      JSON.stringify(Object.fromEntries(Object.entries(draft).reverse())),
    ) as Config
    config.replaceDraft(reversed)
    await nextTick()
    expect(store.outcome('rule', 'r1')).not.toBeNull()
  })

  it('keeps no answer that came for an older draft', async () => {
    const { config, store } = setup()
    let answer: (r: AiExplainReply) => void = () => {}
    vi.spyOn(api.ai, 'explain').mockReturnValue(new Promise((r) => (answer = r)))
    const asking = store.explain('rule', 'r1')
    config.upsertRule({ ...rule({ id: 'r1', zone: 'lan' }), description: 'edited meanwhile' })
    await nextTick()
    answer(explained())
    await asking
    expect(store.outcome('rule', 'r1')).toBeNull()
  })

  it('drops what it has on sign-out', async () => {
    const { store } = setup()
    vi.spyOn(api.ai, 'explain').mockResolvedValue(explained())
    await store.explain('rule', 'r1')
    useAuthStore().user = null
    await nextTick()
    expect(store.outcome('rule', 'r1')).toBeNull()
  })

  it('has nothing to send without a draft', async () => {
    const { config, store } = setup()
    config.reset()
    const asked = vi.spyOn(api.ai, 'explain')
    expect(await store.explain('system')).toBeNull()
    await expect(store.preview('system')).rejects.toThrow('No draft to explain.')
    expect(asked).not.toHaveBeenCalled()
  })
})

const Probe = defineComponent({
  props: {
    logs: { type: Boolean, default: false },
  },
  setup(props) {
    const can = props.logs ? useCanExplainLogs() : useCanExplain()
    return () => h('span', can.value ? 'yes' : 'no')
  },
})

describe('useCanExplain, in a shell that mounts before the session is known', () => {
  const settings = (): AiSettingsReply => ({
    enabled: true,
    ready: true,
    model: 'acme/model-a',
    host: 'api.example.com',
  })

  beforeEach(() => {
    vi.restoreAllMocks()
    setActivePinia(createPinia())
  })

  it('reads nothing until a person that may ask has signed in, then reads once', async () => {
    const read = vi.spyOn(api.ai, 'settings').mockResolvedValue(settings())
    const w = mount(Probe)
    await flushPromises()
    // Nobody yet: the sign-in page and a cold load before the session answers.
    expect(read).not.toHaveBeenCalled()
    expect(w.text()).toBe('no')

    useAuthStore().user = sessionOf({ username: 'op', role: 'operator' })
    await flushPromises()
    expect(read).toHaveBeenCalledOnce()
    expect(w.text()).toBe('yes')
  })

  it('never reads for a viewer, whenever the viewer arrives', async () => {
    const read = vi.spyOn(api.ai, 'settings').mockResolvedValue(settings())
    const w = mount(Probe)
    useAuthStore().user = sessionOf({ username: 'look', role: 'viewer' })
    await flushPromises()
    expect(read).not.toHaveBeenCalled()
    expect(w.text()).toBe('no')

    const late = mount(Probe)
    await flushPromises()
    expect(read).not.toHaveBeenCalled()
    expect(late.text()).toBe('no')
  })

  it('reads at once when the person is there already, and not at all when the settings are', async () => {
    useAuthStore().user = sessionOf({ username: 'op', role: 'admin' })
    const read = vi.spyOn(api.ai, 'settings').mockResolvedValue(settings())
    expect(mount(Probe).text()).toBe('no')
    await flushPromises()
    expect(read).toHaveBeenCalledOnce()

    mount(Probe)
    await flushPromises()
    expect(read).toHaveBeenCalledOnce()
  })

  it('reads again for the next sign-in once the first was reset', async () => {
    const read = vi.spyOn(api.ai, 'settings').mockResolvedValue(settings())
    const auth = useAuthStore()
    mount(Probe)
    auth.user = sessionOf({ username: 'op', role: 'operator' })
    await flushPromises()
    auth.user = null
    useAiStore().reset()
    await flushPromises()
    auth.user = sessionOf({ username: 'other', role: 'operator' })
    await flushPromises()
    expect(read).toHaveBeenCalledTimes(2)
  })

  it('shows no button where the assistant is not there', async () => {
    vi.spyOn(api.ai, 'settings').mockRejectedValue(new Error('not found'))
    const w = mount(Probe)
    useAuthStore().user = sessionOf({ username: 'op', role: 'operator' })
    await flushPromises()
    expect(w.text()).toBe('no')
  })
})

describe('AI explain store, the draft against what is saved', () => {
  beforeEach(() => {
    vi.restoreAllMocks()
  })

  it('drops the explanation and the preview of the draft when what is saved changes, and keeps the others', async () => {
    const { config, store } = setup()
    vi.spyOn(api.ai, 'explainPreview').mockResolvedValue(preview())
    vi.spyOn(api.ai, 'explain').mockResolvedValue(explained())
    await store.explain('draft')
    await store.preview('draft')
    await store.explain('rule', 'r1')
    expect(store.outcome('draft')).not.toBeNull()
    expect(store.previewOf('draft')).not.toBeNull()

    // A confirmed apply makes the draft the saved configuration.
    const generation = store.generation
    const draftGeneration = store.draftGeneration
    config.saved = { ...emptyConfig(), rules: [] }
    await nextTick()
    expect(store.outcome('draft')).toBeNull()
    expect(store.previewOf('draft')).toBeNull()
    expect(store.outcome('rule', 'r1')).not.toBeNull()
    expect(store.draftGeneration).toBeGreaterThan(draftGeneration)
    // Only the draft's explanation depends on what is saved: nothing else is told to let go.
    expect(store.generation).toBe(generation)
  })

  it('lets an explanation or a preview of a rule, an alias or the system rules finish when what is saved changes', async () => {
    const { config, store } = setup()
    const finish: Record<string, (r: AiExplainReply) => void> = {}
    vi.spyOn(api.ai, 'explain').mockImplementation(
      (body) =>
        new Promise<AiExplainReply>((resolve) => {
          finish[body.kind] = resolve
        }),
    )
    let shown: (r: AiPreviewReply) => void = () => {}
    vi.spyOn(api.ai, 'explainPreview').mockImplementation(
      () => new Promise<AiPreviewReply>((resolve) => (shown = resolve)),
    )
    const rule = store.explain('rule', 'r1')
    const system = store.explain('system')
    const draft = store.explain('draft')
    const previewing = store.preview('rule', 'r1')

    config.saved = { ...emptyConfig(), rules: [] }
    await nextTick()
    finish.rule?.(explained())
    finish.system?.(explained({ summary: 'The system rules.' }))
    finish.draft?.(explained({ summary: 'The draft.' }))
    shown(preview())
    await Promise.all([rule, system, draft, previewing])

    expect(store.outcome('rule', 'r1')).toMatchObject({ status: 'explained' })
    expect(store.outcome('system')).toMatchObject({ summary: 'The system rules.' })
    expect(store.previewOf('rule', 'r1')).toEqual(preview())
    // The one that compared against the old saved configuration is dropped.
    expect(store.outcome('draft')).toBeNull()
  })

  it('leaves a draft call that was in flight with nothing to keep', async () => {
    const { config, store } = setup()
    let finish: (r: AiExplainReply) => void = () => {}
    vi.spyOn(api.ai, 'explain').mockReturnValue(
      new Promise<AiExplainReply>((resolve) => (finish = resolve)),
    )
    const asked = store.explain('draft')
    config.saved = { ...emptyConfig(), rules: [] }
    await nextTick()
    finish(explained())
    await asked
    expect(store.outcome('draft')).toBeNull()
  })

  it('sends only seq and time for kind log and maps log refusals cleanly', async () => {
    const { store } = setup()
    const log = { seq: 42, time: '2026-12-12T14:30:00Z' }
    const key = logTargetKey(log)
    const previewed = vi.spyOn(api.ai, 'explainPreview').mockResolvedValueOnce(preview())
    const asked = vi
      .spyOn(api.ai, 'explain')
      .mockResolvedValueOnce(
        withFacts(explained({ summary: 'Blocked by guest-drop.' }), [
          'Explained against the rules as they are now. They may have changed since this packet.',
        ]),
      )

    await store.preview('log', key, undefined, log)
    expect(previewed).toHaveBeenLastCalledWith(
      { kind: 'log', seq: 42, time: '2026-12-12T14:30:00Z' },
      undefined,
    )
    expect(store.previewOf('log', key)).toEqual(preview())

    await store.explain('log', key, 'h1', undefined, log)
    expect(asked).toHaveBeenLastCalledWith(
      { kind: 'log', seq: 42, time: '2026-12-12T14:30:00Z', previewHash: 'h1' },
      undefined,
    )
    expect(store.outcome('log', key)).toMatchObject({
      status: 'explained',
      summary: 'Blocked by guest-drop.',
      facts: [
        'Explained against the rules as they are now. They may have changed since this packet.',
      ],
    })

    for (const [err, want] of [
      [
        new ApiError(409, 'off', [], 'logs_off'),
        'Sending firewall log lines to the AI assistant is turned off. An administrator can turn it on under System › General.',
      ],
      [new ApiError(404, 'gone', [], 'entry_gone'), 'That log entry is no longer in memory.'],
      [
        new ApiError(400, 'nope', [], 'not_explainable'),
        'Only blocked packets with addresses can be explained.',
      ],
    ] as const) {
      asked.mockRejectedValueOnce(err)
      await store.explain('log', key, undefined, undefined, log)
      expect(store.outcome('log', key)).toEqual({ status: 'failed', text: want, facts: [] })
    }
  })

  it('useCanExplainLogs loads settings for operators and requires logsReady', async () => {
    setActivePinia(createPinia())
    const settingsSpy = vi.spyOn(api.ai, 'settings').mockResolvedValue({
      enabled: true,
      ready: true,
      logsReady: true,
      model: 'acme/model-a',
      host: 'api.example.com',
    })
    useAuthStore().user = sessionOf({ username: 'op', role: 'operator' })

    const w = mount(Probe, { props: { logs: true } })
    await flushPromises()
    expect(settingsSpy).toHaveBeenCalledTimes(1)
    expect(w.text()).toBe('yes')
    useAiStore().settings = {
      enabled: true,
      ready: true,
      logsReady: false,
      model: 'acme/model-a',
      host: 'api.example.com',
    }
    await nextTick()
    expect(w.text()).toBe('no')
    w.unmount()
  })

  it('keeps log explanations across draft edits, and drops them on sign-out or resetLog', async () => {
    const { config, store } = setup()
    const auth = useAuthStore()
    auth.user = sessionOf({ username: 'op', role: 'operator' })
    const log = { seq: 42, time: '2026-12-12T14:30:00Z' }
    const key = logTargetKey(log)

    let finishLog!: (r: AiExplainReply) => void
    vi.spyOn(api.ai, 'explainPreview').mockResolvedValue(preview())
    vi.spyOn(api.ai, 'explain').mockImplementation((body) =>
      body.kind === 'log'
        ? new Promise<AiExplainReply>((resolve) => {
            finishLog = resolve
          })
        : Promise.resolve(explained()),
    )

    await store.explain('rule', 'r1')
    await store.preview('log', key, undefined, log)
    const pendingLog = store.explain('log', key, undefined, undefined, log)
    const logGen = store.logGeneration
    const gen = store.generation

    // Editing the draft drops the rule explanation and bumps generation, but leaves logGeneration and the in-flight log call alone.
    config.draft = { ...emptyConfig(), rules: [] }
    config.edits++
    await nextTick()
    expect(store.outcome('rule', 'r1')).toBeNull()
    expect(store.generation).toBeGreaterThan(gen)
    expect(store.logGeneration).toBe(logGen)
    expect(store.previewOf('log', key)).toEqual(preview())

    finishLog(explained({ summary: 'Blocked by guest-drop.' }))
    await pendingLog
    expect(store.outcome('log', key)).toMatchObject({
      status: 'explained',
      summary: 'Blocked by guest-drop.',
    })

    // Closing the log dialog (resetLog) bumps logGeneration and drops log state without touching draft generation.
    const genBeforeClose = store.generation
    store.resetLog()
    expect(store.logGeneration).toBeGreaterThan(logGen)
    expect(store.generation).toBe(genBeforeClose)
    expect(store.outcome('log', key)).toBeNull()
    expect(store.previewOf('log', key)).toBeNull()

    // Sign-out bumps logGeneration too and drops an in-flight log explanation.
    const logGenBeforeSignOut = store.logGeneration
    const inflight = store.explain('log', key, undefined, undefined, log)
    auth.user = null
    await nextTick()
    expect(store.logGeneration).toBeGreaterThan(logGenBeforeSignOut)
    finishLog(explained({ summary: 'Too late.' }))
    await inflight
    expect(store.outcome('log', key)).toBeNull()
  })
})
