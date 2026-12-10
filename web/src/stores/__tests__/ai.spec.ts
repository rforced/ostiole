import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { ApiError, api } from '@/lib/api'
import type {
  AiAskReply,
  AiModelsReply,
  AiSettingsReply,
  Alias,
  Config,
  Rule,
} from '@/lib/types.gen'
import { useAiStore } from '@/stores/ai'
import { useConfigStore } from '@/stores/config'
import { fixture, must } from '@/test/fixtures'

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
  masked: [],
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
        { status: 'failed', model: 'm', truncated: false, masked: [], reason: 'unknown_standin' },
        'The model named something that is not in this configuration.',
      ],
      [
        { status: 'failed', model: 'm', truncated: false, masked: [], reason: 'truncated_reply' },
        'The model ran out of room before it finished.',
      ],
      [
        { status: 'failed', model: 'm', truncated: false, masked: [], reason: 'nope' },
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
      masked: [],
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
      masked: [],
      explanation: 'Which zone?',
    })
    await store.ask(cfg)
    expect(store.outcome).toEqual({ status: 'empty', explanation: 'Which zone?', model: 'm' })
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
    refused(409, 'x', 'no_key')
    await store.ask(cfg)
    expect(store.outcome).toEqual({ status: 'error', text: 'The AI assistant has no key saved.' })
    refused(502, 'DeepInfra did not answer in time', 'timeout')
    await store.ask(cfg)
    expect(store.outcome).toEqual({ status: 'error', text: 'DeepInfra did not answer in time.' })
    refused(400, 'The question contains ZONE_1, a reserved stand-in name. Reword it.')
    await store.ask(cfg)
    expect(store.outcome).toEqual({
      status: 'error',
      text: 'The question contains ZONE_1, a reserved stand-in name. Reword it.',
    })
  })

  it('hands back the new preview of a stale one and sends nothing more', async () => {
    const stale = new ApiError(409, 'what would be sent has changed', [], 'stale_preview')
    stale.body = {
      error: 'x',
      code: 'stale_preview',
      preview: { text: 'new', hash: 'h2', truncated: false, ambiguous: [] },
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

  it('holds the words withheld from the question while the answer is shown, and lets go with it', async () => {
    const masked = [
      { word: 'rose', standIn: 'NAME_7' },
      { word: 'bedtime', standIn: 'NAME_8' },
    ]
    vi.spyOn(api.ai, 'ask').mockResolvedValue(proposal({ masked }))
    const store = asking()
    await store.ask(cfg)
    expect(store.masked).toEqual(masked)
    store.clearOutcome()
    expect(store.masked).toEqual([])

    await store.ask(cfg)
    expect(store.masked).toEqual(masked)
    vi.spyOn(api.ai, 'ask').mockResolvedValue(
      proposal({ status: 'failed', reason: 'bad_reference', masked }),
    )
    await store.ask(cfg)
    expect(store.masked).toEqual(masked)
    store.reset()
    expect(store.masked).toEqual([])
  })

  it('treats an answer with no list of withheld words as none', async () => {
    vi.spyOn(api.ai, 'ask').mockResolvedValue(proposal({ masked: null }))
    const store = asking()
    await store.ask(cfg)
    expect(store.masked).toEqual([])
  })

  it('forgets the withheld words of an answer when the next ask fails', async () => {
    const store = asking()
    vi.spyOn(api.ai, 'ask').mockResolvedValue(
      proposal({ masked: [{ word: 'rose', standIn: 'NAME_7' }] }),
    )
    await store.ask(cfg)
    vi.spyOn(api.ai, 'ask').mockRejectedValue(new ApiError(500, 'broke'))
    await store.ask(cfg)
    expect(store.masked).toEqual([])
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
