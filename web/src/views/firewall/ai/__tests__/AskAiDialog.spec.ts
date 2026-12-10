import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { nextTick } from 'vue'

import { ApiError, api } from '@/lib/api'
import type { AiAskReply, AiItem, AiPreviewReply, Alias, Rule } from '@/lib/types.gen'
import { useAiStore } from '@/stores/ai'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { emptyConfig, must, rule, sessionOf } from '@/test/fixtures'
import AskAiDialog from '@/views/firewall/ai/AskAiDialog.vue'

const stubs = {
  AppDialog: {
    props: ['open', 'title', 'description'],
    template: '<div v-if="open" :data-title="title"><slot /><slot name="footer" /></div>',
  },
  CountryPicker: true,
}

const QUESTION = 'let lan reach the printers on 631'

function mountDialog() {
  const config = useConfigStore()
  const cfg = {
    ...emptyConfig(),
    zones: [{ name: 'lan' }, { name: 'wan', external: true }],
    rules: [
      rule({ id: 'r1', zone: 'lan', description: 'first' }),
      rule({ id: 'r2', zone: 'lan', description: 'second' }),
    ],
  }
  config.saved = cfg
  config.replaceDraft(cfg)
  useAuthStore().user = sessionOf({ username: 'op', role: 'operator' })
  const wrapper = mount(AskAiDialog, {
    props: {
      open: true,
      'onUpdate:open': (v: boolean) => void wrapper.setProps({ open: v }),
    },
    global: { stubs },
  })
  return { wrapper, config, ai: useAiStore() }
}

async function type(wrapper: ReturnType<typeof mount>, text = QUESTION) {
  await wrapper.get('#ai-question').setValue(text)
}

const button = (wrapper: ReturnType<typeof mount>, label: string) =>
  must(wrapper.findAll('button').find((b) => b.text() === label))

const preview = (over: Partial<AiPreviewReply> = {}): AiPreviewReply => ({
  text: 'System:\nrules\n\nUser:\nlet ZONE_1 reach ALIAS_1 on 631',
  hash: 'h1',
  truncated: false,
  ambiguous: [],
  deviceOver: [],
  masked: [],
  ...over,
})

const item = (over: Partial<AiItem> & Pick<AiItem, 'kind' | 'value'>): AiItem => ({
  flags: [],
  invented: [],
  ...over,
})

const aliasValue = (name = 'printers'): Alias => ({
  name,
  type: 'hosts',
  entries: ['192.0.2.10', '192.0.2.11'],
})

const ruleValue = (over: Partial<Rule> = {}): Rule => ({
  id: '',
  enabled: true,
  zone: 'lan',
  action: 'accept',
  protocol: 'tcp',
  source: {},
  destination: { alias: 'printers', ports: ['631'] },
  description: 'Printing',
  ...over,
})

const proposal = (items: AiItem[], over: Partial<AiAskReply> = {}): AiAskReply => ({
  status: 'proposal',
  model: 'acme/model-a',
  truncated: false,
  masked: [],
  explanation: 'Lets lan print.',
  items,
  usage: { in: 1200, out: 80 },
  ...over,
})

async function ask(wrapper: ReturnType<typeof mount>) {
  await button(wrapper, 'Ask').trigger('click')
  await flushPromises()
}

describe('AskAiDialog question', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.restoreAllMocks()
  })

  it('sends nothing, and shows no preview, until asked', async () => {
    const asked = vi.spyOn(api.ai, 'ask')
    const previewed = vi.spyOn(api.ai, 'preview')
    const { wrapper } = mountDialog()
    expect(wrapper.text()).toContain('0 of 1,000 characters.')
    await type(wrapper)
    expect(wrapper.text()).toContain('33 of 1,000 characters.')
    expect(wrapper.find('#ai-preview').exists()).toBe(false)
    expect(asked).not.toHaveBeenCalled()
    expect(previewed).not.toHaveBeenCalled()
  })

  it('cannot ask without a question', async () => {
    const { wrapper } = mountDialog()
    expect(button(wrapper, 'Ask').element.disabled).toBe(true)
    expect(button(wrapper, 'Show what will be sent').element.disabled).toBe(true)
    await type(wrapper)
    expect(button(wrapper, 'Ask').element.disabled).toBe(false)
  })

  it('shows the exact text on request, hides it again, and drops it when the question changes', async () => {
    const previewed = vi.spyOn(api.ai, 'preview').mockResolvedValue(preview())
    const { wrapper, config } = mountDialog()
    await type(wrapper)
    await button(wrapper, 'Show what will be sent').trigger('click')
    await flushPromises()
    expect(previewed).toHaveBeenCalledWith({ question: QUESTION, config: config.draft }, undefined)
    expect(wrapper.get('#ai-preview').text()).toBe(preview().text)
    await button(wrapper, 'Hide it').trigger('click')
    expect(wrapper.find('#ai-preview').exists()).toBe(false)

    await button(wrapper, 'Show what will be sent').trigger('click')
    await flushPromises()
    await type(wrapper, `${QUESTION} please`)
    expect(wrapper.find('#ai-preview').exists()).toBe(false)
  })

  it('says what was cut and which names matched twice', async () => {
    vi.spyOn(api.ai, 'preview').mockResolvedValue(preview({ truncated: true, ambiguous: ['lan'] }))
    const { wrapper } = mountDialog()
    await type(wrapper)
    await button(wrapper, 'Show what will be sent').trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('Part of the configuration is cut to fit')
    expect(wrapper.text()).toContain('matched more than one thing')
    expect(wrapper.text()).toContain('picked by a fixed order of kinds')
    expect(wrapper.text()).not.toContain('the first was used')
    expect(wrapper.text()).toContain('lan')
  })

  it('says which stretches were read as a device and not as the name set here', async () => {
    vi.spyOn(api.ai, 'preview').mockResolvedValue(
      preview({ deviceOver: ['kids-tablet', 'guest lan'] }),
    )
    const { wrapper } = mountDialog()
    await type(wrapper)
    expect(wrapper.text()).not.toContain('read as the device')
    await button(wrapper, 'Show what will be sent').trigger('click')
    await flushPromises()
    const line = wrapper.findAll('p').find((p) => p.text().includes('read as the device'))
    expect(must(line).text()).toContain('kids-tablet, guest lan')
    expect(must(line).text()).toContain('not as the name set here')
    expect(must(line).text()).toContain('the device chose its own name')
    expect(wrapper.text()).not.toContain('picked by a fixed order of kinds')
  })

  describe('the words withheld from the model', () => {
    const some = [
      { word: 'rose', standIn: 'NAME_7' },
      { word: 'bedtime', standIn: 'NAME_8' },
    ]
    const many = ['rose', 'bedtime', 'garden', 'pluto', 'anna'].map((word, i) => ({
      word,
      standIn: `NAME_${i + 1}`,
    }))

    async function previewed(masked: typeof some) {
      vi.spyOn(api.ai, 'preview').mockResolvedValue(preview({ masked }))
      const made = mountDialog()
      await type(made.wrapper)
      await button(made.wrapper, 'Show what will be sent').trigger('click')
      await flushPromises()
      return made.wrapper
    }

    it('are listed under the preview, with the stand-in each went out as', async () => {
      const wrapper = await previewed(some)
      const line = must(wrapper.findAll('p').find((p) => p.text().includes('Withheld from')))
      expect(line.text()).toBe('Withheld from the model: rose (NAME_7), bedtime (NAME_8).')
      expect(wrapper.text()).not.toContain('Most of this question was withheld')
    })

    it('say nothing when there are none', async () => {
      const wrapper = await previewed([])
      expect(wrapper.text()).not.toContain('Withheld from')
      expect(wrapper.text()).not.toContain('Most of this question')
    })

    it('add that most of the question went at five or more', async () => {
      const wrapper = await previewed(many.slice(0, 4))
      expect(wrapper.text()).not.toContain('Most of this question')
      const five = await previewed(many)
      expect(five.text()).toContain(
        'Most of this question was withheld. The assistant reads common English and firewall terms.',
      )
    })

    it('are shown as text, never as markup', async () => {
      const wrapper = await previewed([{ word: '<b>x</b>', standIn: 'NAME_1' }])
      expect(wrapper.find('b').exists()).toBe(false)
      expect(wrapper.text()).toContain('<b>x</b> (NAME_1)')
    })

    it('are listed in the result too, whatever the answer was', async () => {
      vi.spyOn(api.ai, 'ask').mockResolvedValue(proposal([], { masked: many }))
      const { wrapper } = mountDialog()
      await type(wrapper)
      await ask(wrapper)
      expect(wrapper.text()).toContain(
        'Withheld from the model: rose (NAME_1), bedtime (NAME_2), garden (NAME_3), pluto (NAME_4), anna (NAME_5).',
      )
      expect(wrapper.text()).toContain('Most of this question was withheld.')
    })

    it('are listed beside a refusal of what the model said', async () => {
      vi.spyOn(api.ai, 'ask').mockResolvedValue({
        status: 'failed',
        model: 'm',
        truncated: false,
        masked: some,
        reason: 'bad_reference',
      })
      const { wrapper } = mountDialog()
      await type(wrapper)
      await ask(wrapper)
      expect(wrapper.text()).toContain('Withheld from the model: rose (NAME_7), bedtime (NAME_8).')
      expect(wrapper.text()).not.toContain('Most of this question')
    })

    it('are not listed in the result when none were withheld', async () => {
      vi.spyOn(api.ai, 'ask').mockResolvedValue(proposal([]))
      const { wrapper } = mountDialog()
      await type(wrapper)
      await ask(wrapper)
      expect(wrapper.text()).not.toContain('Withheld from')
    })
  })

  it('says nothing of devices when none was read over a name', async () => {
    vi.spyOn(api.ai, 'preview').mockResolvedValue(preview({ deviceOver: [] }))
    const { wrapper } = mountDialog()
    await type(wrapper)
    await button(wrapper, 'Show what will be sent').trigger('click')
    await flushPromises()
    expect(wrapper.text()).not.toContain('read as the device')
  })

  it('shows why a question was refused before anything was sent', async () => {
    vi.spyOn(api.ai, 'preview').mockRejectedValue(
      new ApiError(400, 'The question contains ZONE_1, a reserved stand-in name. Reword it.'),
    )
    const { wrapper } = mountDialog()
    await type(wrapper, 'allow ZONE_1')
    await button(wrapper, 'Show what will be sent').trigger('click')
    await flushPromises()
    expect(wrapper.get('[role=alert]').text()).toContain('reserved stand-in name')
  })

  it('sends the hash of the preview that was read, and none otherwise', async () => {
    vi.spyOn(api.ai, 'preview').mockResolvedValue(preview())
    const asked = vi.spyOn(api.ai, 'ask').mockResolvedValue(proposal([]))
    const { wrapper } = mountDialog()
    await type(wrapper)
    await ask(wrapper)
    expect(must(asked.mock.calls[0])[0]).not.toHaveProperty('previewHash')

    await button(wrapper, 'Ask again').trigger('click')
    await button(wrapper, 'Show what will be sent').trigger('click')
    await flushPromises()
    await ask(wrapper)
    expect(must(asked.mock.calls[1])[0]).toMatchObject({ previewHash: 'h1' })
  })

  it('shows the new text when what would be sent changed, and stays on the question', async () => {
    vi.spyOn(api.ai, 'preview').mockResolvedValue(preview())
    const stale = new ApiError(409, 'changed', [], 'stale_preview')
    stale.body = {
      error: 'changed',
      code: 'stale_preview',
      preview: preview({ text: 'new text', hash: 'h2' }),
    }
    vi.spyOn(api.ai, 'ask').mockRejectedValue(stale)
    const { wrapper } = mountDialog()
    await type(wrapper)
    await button(wrapper, 'Show what will be sent').trigger('click')
    await flushPromises()
    await ask(wrapper)
    expect(wrapper.get('#ai-preview').text()).toBe('new text')
    expect(wrapper.text()).toContain('What would be sent changed since you read it.')
    expect(wrapper.find('#ai-question').exists()).toBe(true)
  })

  it('closes on Cancel when nothing is running', async () => {
    const { wrapper } = mountDialog()
    await button(wrapper, 'Cancel').trigger('click')
    expect(wrapper.props('open')).toBe(false)
  })

  it('names the host the question goes to, once the settings are known', async () => {
    const { wrapper, ai } = mountDialog()
    expect(wrapper.text()).not.toContain('Sent to')
    ai.settings = { enabled: true, ready: true, model: 'acme/model-a', host: 'api.example.com' }
    await nextTick()
    expect(wrapper.text()).toContain('Sent to api.example.com.')
  })

  it('holds the question and says so when the assistant is not on', async () => {
    const send = vi.spyOn(api.ai, 'ask')
    const { wrapper, ai } = mountDialog()
    ai.settings = { enabled: false, ready: false, model: 'acme/model-a', host: 'api.example.com' }
    await type(wrapper)
    expect(wrapper.get('[role=status]').text()).toBe('The AI assistant is turned off.')
    expect(wrapper.text()).not.toContain('Sent to')
    expect(button(wrapper, 'Ask').element.disabled).toBe(true)
    expect(button(wrapper, 'Show what will be sent').element.disabled).toBe(true)
    await button(wrapper, 'Ask').trigger('click')
    expect(send).not.toHaveBeenCalled()

    ai.settings = { enabled: true, ready: true, model: 'acme/model-a', host: 'api.example.com' }
    await nextTick()
    expect(wrapper.find('[role=status]').exists()).toBe(false)
    expect(button(wrapper, 'Ask').element.disabled).toBe(false)
  })

  it('reads the settings again each time it opens, since the endpoint may have moved', async () => {
    const read = vi.spyOn(api.ai, 'settings').mockResolvedValue({
      enabled: true,
      ready: true,
      model: 'acme/model-a',
      host: 'llm.example.net',
    })
    const { wrapper, ai } = mountDialog()
    ai.settings = { enabled: true, ready: true, model: 'acme/model-a', host: 'api.example.com' }
    await nextTick()
    expect(wrapper.text()).toContain('Sent to api.example.com.')
    expect(read).not.toHaveBeenCalled()

    await wrapper.setProps({ open: false })
    await wrapper.setProps({ open: true })
    await flushPromises()
    expect(read).toHaveBeenCalledTimes(1)
    expect(wrapper.text()).toContain('Sent to llm.example.net.')
    expect(wrapper.text()).not.toContain('api.example.com')
  })

  it('keeps the host it has when the settings cannot be read', async () => {
    vi.spyOn(api.ai, 'settings').mockRejectedValue(new Error('offline'))
    const { wrapper, ai } = mountDialog()
    ai.settings = { enabled: true, ready: true, model: 'acme/model-a', host: 'api.example.com' }
    await wrapper.setProps({ open: false })
    await wrapper.setProps({ open: true })
    await flushPromises()
    expect(wrapper.text()).toContain('Sent to api.example.com.')
  })
})

describe('AskAiDialog waiting', () => {
  let signal: AbortSignal | undefined
  let answer: ((r: AiAskReply) => void) | undefined

  beforeEach(() => {
    setActivePinia(createPinia())
    vi.restoreAllMocks()
    vi.useFakeTimers()
    signal = undefined
    vi.spyOn(api.ai, 'ask').mockImplementation(
      (_body, s) =>
        new Promise((resolve, reject) => {
          signal = s
          answer = resolve
          s?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')))
        }),
    )
  })
  afterEach(() => vi.useRealTimers())

  async function waiting() {
    const made = mountDialog()
    made.ai.settings = {
      enabled: true,
      ready: true,
      model: 'acme/model-a',
      host: 'api.example.com',
    }
    await type(made.wrapper)
    await button(made.wrapper, 'Ask').trigger('click')
    return made
  }

  const settle = async (ms = 0) => {
    await vi.advanceTimersByTimeAsync(ms)
    await nextTick()
  }

  it('holds the question as typed and read-only, with Asking and Stop', async () => {
    const { wrapper } = await waiting()
    expect(button(wrapper, 'Asking…').element.disabled).toBe(true)
    expect(wrapper.get<HTMLTextAreaElement>('#ai-question').element.readOnly).toBe(true)
    expect(wrapper.get<HTMLTextAreaElement>('#ai-question').element.value).toBe(QUESTION)
    expect(button(wrapper, 'Stop')).toBeTruthy()
    expect(wrapper.findAll('button').some((b) => b.text() === 'Cancel')).toBe(false)
  })

  it('says nothing for ten seconds, then shows the host and a clock that counts', async () => {
    const { wrapper } = await waiting()
    await settle(9000)
    expect(wrapper.text()).not.toContain('Waiting for')
    await settle(1000)
    expect(wrapper.text()).toContain(
      'Waiting for api.example.com, 0:10. A slow model can take up to three minutes.',
    )
    await settle(32000)
    expect(wrapper.text()).toContain('Waiting for api.example.com, 0:42.')
    await settle(60000)
    expect(wrapper.text()).toContain('Waiting for api.example.com, 1:42.')
  })

  it('stops the clock when the answer comes', async () => {
    const { wrapper } = await waiting()
    await settle(15000)
    expect(vi.getTimerCount()).toBe(1)
    must(answer)(proposal([item({ kind: 'alias', value: aliasValue() })]))
    await settle()
    expect(wrapper.text()).not.toContain('Waiting for')
    expect(vi.getTimerCount()).toBe(0)
  })

  it('aborts on Stop, keeps the dialog and the question, and says what may still happen', async () => {
    const { wrapper, ai } = await waiting()
    await button(wrapper, 'Stop').trigger('click')
    await settle()
    expect(must(signal).aborted).toBe(true)
    expect(wrapper.props('open')).toBe(true)
    expect(ai.outcome).toBeNull()
    expect(wrapper.get<HTMLTextAreaElement>('#ai-question').element.value).toBe(QUESTION)
    expect(wrapper.get<HTMLTextAreaElement>('#ai-question').element.readOnly).toBe(false)
    expect(wrapper.get('[role=status]').text()).toBe(
      'Stopped. The endpoint may still finish this request and bill it.',
    )
    expect(button(wrapper, 'Cancel')).toBeTruthy()
    expect(button(wrapper, 'Ask').element.disabled).toBe(false)

    await type(wrapper, `${QUESTION} now`)
    expect(wrapper.find('[role=status]').exists()).toBe(false)
  })

  it('forgets the note when the next ask starts', async () => {
    const { wrapper } = await waiting()
    await button(wrapper, 'Stop').trigger('click')
    await settle()
    await button(wrapper, 'Ask').trigger('click')
    expect(wrapper.find('[role=status]').exists()).toBe(false)
  })

  it('aborts when the dialog is closed', async () => {
    const { wrapper } = await waiting()
    await wrapper.setProps({ open: false })
    expect(must(signal).aborted).toBe(true)
  })

  it('aborts when the page leaves while it waits, and stops its clock', async () => {
    const { wrapper } = await waiting()
    await settle(3000)
    wrapper.unmount()
    expect(must(signal).aborted).toBe(true)
    expect(vi.getTimerCount()).toBe(0)
  })

  it('does not say it stopped an ask that was answered before Stop landed', async () => {
    vi.mocked(api.ai.ask).mockImplementation(
      () =>
        new Promise((resolve) => {
          answer = resolve
        }),
    )
    const { wrapper } = await waiting()
    await button(wrapper, 'Stop').trigger('click')
    must(answer)(proposal([item({ kind: 'alias', value: aliasValue() })]))
    await settle()
    expect(wrapper.text()).toContain('From the Model')
    await button(wrapper, 'Ask again').trigger('click')
    expect(wrapper.text()).not.toContain('Stopped.')
  })

  it.each([
    ['ask_busy', 'A question from this account is still waiting for its answer.'],
    ['ask_busy_router', 'The assistant is busy with other questions. Try again shortly.'],
  ])('says %s as a sentence, with no number', async (code, text) => {
    vi.mocked(api.ai.ask).mockRejectedValue(new ApiError(429, 'busy', [], code))
    const { wrapper } = mountDialog()
    await type(wrapper)
    await button(wrapper, 'Ask').trigger('click')
    await settle()
    expect(wrapper.get('[role=alert]').text()).toBe(text)
  })

  it('says the three minutes when the endpoint does not answer', async () => {
    vi.mocked(api.ai.ask).mockRejectedValue(
      new ApiError(502, 'the endpoint did not answer within three minutes', [], 'timeout'),
    )
    const { wrapper } = mountDialog()
    await type(wrapper)
    await button(wrapper, 'Ask').trigger('click')
    await settle()
    expect(wrapper.get('[role=alert]').text()).toBe(
      'The endpoint did not answer within three minutes.',
    )
  })
})

describe('AskAiDialog answer', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.restoreAllMocks()
  })

  async function answered(reply: AiAskReply) {
    vi.spyOn(api.ai, 'ask').mockResolvedValue(reply)
    const made = mountDialog()
    await type(made.wrapper)
    await ask(made.wrapper)
    return made
  }

  it('labels the explanation as the model’s and renders it as text', async () => {
    const { wrapper } = await answered(
      proposal([item({ kind: 'alias', value: aliasValue() })], {
        explanation: '<img src=x onerror=alert(1)> Lets lan print.',
        warnings: ['Check the address'],
      }),
    )
    expect(wrapper.get('h3').text()).toBe('From the Model')
    expect(wrapper.text()).toContain('<img src=x onerror=alert(1)> Lets lan print.')
    expect(wrapper.find('img').exists()).toBe(false)
    expect(wrapper.text()).toContain('Check the address')
  })

  it('summarises each item in the tables’ words', async () => {
    const { wrapper } = await answered(
      proposal([
        item({ kind: 'alias', value: aliasValue() }),
        item({ kind: 'rule', value: ruleValue() }),
        item({
          kind: 'portForward',
          value: {
            id: '',
            enabled: true,
            zone: 'wan',
            protocol: 'tcp',
            ports: ['443'],
            target: '192.0.2.10',
            targetPort: '8443',
          },
        }),
        item({
          kind: 'outboundRule',
          value: { id: '', enabled: true, zone: 'wan', source: ['192.0.2.0/24'], noNat: true },
        }),
      ]),
    )
    const cards = wrapper.findAll('li[aria-label]').map((c) => c.text())
    expect(cards[0]).toContain('printers · hosts · 192.0.2.10, 192.0.2.11')
    expect(cards[1]).toContain('accept tcp from any to @printers : 631 in lan')
    expect(cards[2]).toContain('tcp 443 arriving in wan to 192.0.2.10:8443')
    expect(cards[3]).toContain('wan: 192.0.2.0/24 to anywhere as not translated')
  })

  it('shows each flag by its text above the item, and what the model wrote itself', async () => {
    const { wrapper } = await answered(
      proposal([
        item({
          kind: 'rule',
          value: ruleValue({ zone: 'wan', destination: { addresses: ['203.0.113.7'] } }),
          flags: [
            { code: 'opens_wan', text: 'Lets traffic in from an external zone.' },
            {
              code: 'self_named_device',
              text: 'nas (192.0.2.10) is known only by a name the device chose for itself.',
            },
          ],
          invented: ['203.0.113.7'],
        }),
      ]),
    )
    const card = wrapper.get('li[aria-label]')
    expect(card.get('[data-flag=opens_wan]').text()).toBe('Lets traffic in from an external zone.')
    expect(card.get('[data-flag=self_named_device]').text()).toContain('nas (192.0.2.10)')
    expect(card.text()).toContain('Written by the model, not from this configuration: 203.0.113.7')
    const text = card.text()
    expect(text.indexOf('Lets traffic in')).toBeLessThan(text.indexOf('accept tcp'))
  })

  it('says how many tokens the question took, and never a price', async () => {
    const { wrapper } = await answered(
      proposal([item({ kind: 'alias', value: aliasValue() })], { usage: { in: 12345, out: 80 } }),
    )
    expect(wrapper.text()).toContain('acme/model-a: 12,345 tokens in, 80 out.')
    expect(wrapper.text()).not.toContain('$')
  })

  it('names only the model when the endpoint sent no usage', async () => {
    const { wrapper } = await answered(
      proposal([item({ kind: 'alias', value: aliasValue() })], { usage: { in: 0, out: 0 } }),
    )
    expect(wrapper.text()).toContain('acme/model-a.')
    expect(wrapper.text()).not.toContain('0 tokens in')
  })

  it('says where each rule goes, and when the rule it was to follow is gone', async () => {
    const { wrapper, config } = await answered(
      proposal([
        item({ kind: 'rule', value: ruleValue(), placeAfter: 'top' }),
        item({ kind: 'rule', value: ruleValue(), placeAfter: 'r1' }),
        item({ kind: 'rule', value: ruleValue(), placeAfter: 'gone' }),
        item({ kind: 'rule', value: ruleValue(), placeAfter: '' }),
      ]),
    )
    expect(config.rules.map((r) => r.id)).toEqual(['r1', 'r2'])
    const cards = wrapper.findAll('li[aria-label]').map((c) => c.text())
    expect(cards[0]).toContain('At the top of the rules for lan.')
    expect(cards[1]).toContain('After rule r1.')
    expect(cards[2]).toContain(
      'The rule it was to follow is no longer in the draft, so it goes at the end.',
    )
    expect(cards[3]).toContain('At the end of the rules for lan.')
  })

  it('shows the model’s question when it asks back', async () => {
    const { wrapper } = await answered({
      status: 'empty',
      model: 'm',
      truncated: false,
      masked: [],
      explanation: 'Which zone do you mean?',
    })
    expect(wrapper.text()).toContain('Which zone do you mean?')
    expect(wrapper.find('li[aria-label]').exists()).toBe(false)
  })

  it('lists what the validators refused in place of a proposal', async () => {
    const { wrapper } = await answered({
      status: 'invalid',
      model: 'm',
      truncated: false,
      masked: [],
      issues: [
        { path: 'items[0].destination.alias', message: 'alias printers is not defined' },
        { path: 'items[2].source.addresses[1]', message: 'not an address' },
        { path: 'items[1].destination.portAlias', message: 'not a port alias' },
        { path: 'items[0].source.notAddresses', message: 'not a flag' },
        { path: '', message: 'an existing rule now clashes' },
      ],
    })
    const text = wrapper.text()
    expect(text).toContain('Item 1, destination alias: alias printers is not defined')
    expect(text).toContain('Item 3, source addresses 2: not an address')
    expect(text).toContain('Item 2, destination port alias: not a port alias')
    expect(text).toContain('Item 1, source not addresses: not a flag')
    expect(text).toContain('an existing rule now clashes')
    expect(text).not.toContain('items[')
    expect(text).not.toMatch(/portAlias|notAddresses/)
    expect(wrapper.find('li[aria-label]').exists()).toBe(false)
  })

  it('says a failed answer in one sentence and asks again on request', async () => {
    const { wrapper, ai } = await answered({
      status: 'failed',
      model: 'm',
      truncated: false,
      masked: [],
      reason: 'bad_reply',
    })
    expect(wrapper.get('[role=alert]').text()).toBe("The model's answer could not be read.")
    await button(wrapper, 'Ask again').trigger('click')
    expect(ai.outcome).toBeNull()
    expect(wrapper.get<HTMLTextAreaElement>('#ai-question').element.value).toBe(QUESTION)
  })

  it('says a refusal in one sentence', async () => {
    vi.spyOn(api.ai, 'ask').mockRejectedValue(
      new ApiError(502, 'the endpoint refused the API key', [], 'auth'),
    )
    const { wrapper } = mountDialog()
    await type(wrapper)
    await ask(wrapper)
    expect(wrapper.get('[role=alert]').text()).toBe(
      'The endpoint did not accept the key, or needs one. An administrator can check it under System › General.',
    )
  })
})

describe('AskAiDialog review and add', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.restoreAllMocks()
  })

  async function answered(items: AiItem[]) {
    vi.spyOn(api.ai, 'ask').mockResolvedValue(proposal(items))
    const made = mountDialog()
    await type(made.wrapper)
    await ask(made.wrapper)
    return made
  }

  it('steps aside for the editor, adds the rule where the reply put it, and comes back', async () => {
    const { wrapper, config } = await answered([
      item({
        kind: 'rule',
        value: ruleValue({ destination: { addresses: ['192.0.2.10'], ports: ['631'] } }),
        placeAfter: 'r1',
      }),
    ])
    await button(wrapper, 'Review and add').trigger('click')
    expect(wrapper.props('open')).toBe(false)
    expect(wrapper.text()).not.toContain('From the Model')
    expect(wrapper.get<HTMLInputElement>('#rule-desc').element.value).toBe('Printing')
    expect(config.dirty).toBe(false)

    await wrapper.get('#rule-form').trigger('submit')
    expect(config.rules.map((r) => r.description)).toEqual(['first', 'Printing', 'second'])
    expect(must(config.rules[1]).id).toMatch(/^r/)
    expect(wrapper.props('open')).toBe(true)
    expect(wrapper.text()).toContain('Added to draft')
    expect(wrapper.text()).not.toContain('Review and add')
  })

  it('keeps an answer to review when the assistant is turned off, and asks no more', async () => {
    const { wrapper, ai } = await answered([
      item({ kind: 'rule', value: ruleValue({ destination: {} }) }),
      item({ kind: 'alias', value: aliasValue() }),
    ])
    vi.spyOn(api.ai, 'settings').mockResolvedValue({
      enabled: false,
      ready: false,
      model: 'acme/model-a',
      host: 'api.example.com',
    })
    await button(wrapper, 'Review and add').trigger('click')
    await button(wrapper, 'Cancel').trigger('click')
    await flushPromises()
    expect(wrapper.props('open')).toBe(true)
    expect(ai.ready).toBe(false)
    expect(wrapper.get('[role=status]').text()).toBe('The AI assistant is turned off.')
    expect(wrapper.findAll('button').filter((b) => b.text() === 'Review and add')).toHaveLength(2)

    await button(wrapper, 'Ask again').trigger('click')
    expect(button(wrapper, 'Ask').element.disabled).toBe(true)
  })

  it('puts a rule at the top of its zone', async () => {
    const { wrapper, config } = await answered([
      item({
        kind: 'rule',
        value: ruleValue({ destination: { addresses: ['192.0.2.10'] } }),
        placeAfter: 'top',
      }),
    ])
    await button(wrapper, 'Review and add').trigger('click')
    await wrapper.get('#rule-form').trigger('submit')
    expect(config.rules.map((r) => r.description)).toEqual(['Printing', 'first', 'second'])
  })

  it('adds nothing when the editor is cancelled, and the item stays to review', async () => {
    const { wrapper, config } = await answered([
      item({ kind: 'rule', value: ruleValue({ destination: {} }) }),
    ])
    await button(wrapper, 'Review and add').trigger('click')
    await button(wrapper, 'Cancel').trigger('click')
    await flushPromises()
    expect(config.dirty).toBe(false)
    expect(wrapper.props('open')).toBe(true)
    expect(button(wrapper, 'Review and add')).toBeTruthy()
  })

  it('holds a rule back until the alias it uses is in the draft, and follows a rename', async () => {
    const { wrapper, config } = await answered([
      item({ kind: 'rule', value: ruleValue() }),
      item({ kind: 'alias', value: aliasValue() }),
    ])
    const review = () => wrapper.findAll('button').filter((b) => b.text() === 'Review and add')
    expect(must(review()[0]).element.disabled).toBe(true)
    expect(wrapper.text()).toContain('Add the alias printers first.')

    await must(review()[1]).trigger('click')
    expect(wrapper.get<HTMLInputElement>('#alias-name').element.value).toBe('printers')
    await wrapper.get('#alias-name').setValue('office_printers')
    await wrapper.get('#alias-form').trigger('submit')
    expect(config.aliases.map((a) => a.name)).toEqual(['office_printers'])

    expect(wrapper.text()).not.toContain('Add the alias')
    expect(must(review()[0]).element.disabled).toBe(false)
    await must(review()[0]).trigger('click')
    expect(wrapper.get<HTMLSelectElement>('#destination-alias').element.value).toBe(
      'office_printers',
    )
    await wrapper.get('#rule-form').trigger('submit')
    expect(must(config.rules.at(-1)).destination.alias).toBe('office_printers')
    expect(wrapper.text()).not.toContain('Review and add')
  })

  it('adds a port forward and an outbound rule through their editors', async () => {
    const { wrapper, config } = await answered([
      item({
        kind: 'portForward',
        value: {
          id: '',
          enabled: true,
          zone: 'wan',
          protocol: 'tcp',
          ports: ['443'],
          target: '192.0.2.10',
        },
      }),
      item({
        kind: 'outboundRule',
        value: { id: '', enabled: true, zone: 'wan', source: ['192.0.2.0/24'] },
      }),
    ])
    const review = () => wrapper.findAll('button').filter((b) => b.text() === 'Review and add')
    await must(review()[0]).trigger('click')
    expect(wrapper.get<HTMLInputElement>('#pf-ports').element.value).toBe('443')
    await wrapper.get('#port-forward-form').trigger('submit')
    expect(must(config.nat.portForwards)[0]).toMatchObject({
      zone: 'wan',
      ports: ['443'],
      target: '192.0.2.10',
    })

    await must(review()[0]).trigger('click')
    expect(wrapper.get<HTMLTextAreaElement>('#nat-source').element.value).toBe('192.0.2.0/24')
    await wrapper.get('#outbound-form').trigger('submit')
    expect(must(config.nat.outbound.rules)[0]).toMatchObject({
      zone: 'wan',
      source: ['192.0.2.0/24'],
    })
    expect(wrapper.findAll('button').some((b) => b.text() === 'Review and add')).toBe(false)
  })

  it('holds Ask while the preview is being read, so the hash it sends is of what was read', async () => {
    let finish: (p: AiPreviewReply) => void = () => {}
    vi.spyOn(api.ai, 'preview').mockImplementation(
      () => new Promise((resolve) => (finish = resolve)),
    )
    const { wrapper } = mountDialog()
    await type(wrapper)
    await button(wrapper, 'Show what will be sent').trigger('click')
    expect(button(wrapper, 'Ask').element.disabled).toBe(true)
    finish(preview())
    await flushPromises()
    expect(button(wrapper, 'Ask').element.disabled).toBe(false)
  })

  // The proposal outlives the dialog; what the draft holds is what counts.
  it('shows an added item as added only while the draft holds it', async () => {
    const { wrapper, config } = await answered([
      item({ kind: 'alias', value: aliasValue() }),
      item({ kind: 'rule', value: ruleValue() }),
    ])
    const review = () => wrapper.findAll('button').filter((b) => b.text() === 'Review and add')
    await must(review()[0]).trigger('click')
    await wrapper.get('#alias-form').trigger('submit')
    expect(wrapper.text()).toContain('Added to draft')
    expect(review()).toHaveLength(1)
    expect(must(review()[0]).element.disabled).toBe(false)

    config.aliases.splice(0)
    await flushPromises()
    expect(wrapper.text()).not.toContain('Added to draft')
    expect(review()).toHaveLength(2)
    expect(must(review()[1]).element.disabled).toBe(true)
    expect(wrapper.text()).toContain('Add the alias printers first.')
  })

  // First match wins, so two rules proposed for the top stay in the order given.
  it('adds rules proposed for the same place in the order they were proposed', async () => {
    const drop = ruleValue({ action: 'drop', description: 'Block', destination: {} })
    const allow = ruleValue({ description: 'Allow', destination: {} })
    const { wrapper, config } = await answered([
      item({ kind: 'rule', value: drop, placeAfter: 'top' }),
      item({ kind: 'rule', value: allow, placeAfter: 'top' }),
    ])
    const review = () => wrapper.findAll('button').filter((b) => b.text() === 'Review and add')
    await must(review()[1]).trigger('click')
    await wrapper.get('#rule-form').trigger('submit')
    await must(review()[0]).trigger('click')
    await wrapper.get('#rule-form').trigger('submit')
    expect(config.rules.map((r) => r.description)).toEqual(['Block', 'Allow', 'first', 'second'])
  })

  // The card is the one line read to judge whether the order is safe, so it says
  // what Save will do, whichever of the two is reviewed first.
  it('says the place Save will use once a rule from the same answer is in the draft', async () => {
    const drop = ruleValue({ action: 'drop', description: 'Block', destination: {} })
    const allow = ruleValue({ description: 'Allow', destination: {} })
    const { wrapper } = await answered([
      item({ kind: 'rule', value: drop, placeAfter: 'top' }),
      item({ kind: 'rule', value: allow, placeAfter: 'top' }),
    ])
    const review = () => wrapper.findAll('button').filter((b) => b.text() === 'Review and add')
    const cards = () => wrapper.findAll('li[aria-label]').map((c) => c.text())
    expect(cards()[0]).toContain('At the top of the rules for lan.')
    expect(cards()[1]).toContain('At the top of the rules for lan.')

    await must(review()[1]).trigger('click')
    await wrapper.get('#rule-form').trigger('submit')
    expect(cards()[0]).toContain('Right before the rule below it in this answer.')
    expect(cards()[0]).not.toContain('At the top')

    await must(review()[0]).trigger('click')
    await wrapper.get('#rule-form').trigger('submit')
    expect(wrapper.findAll('li[aria-label]').every((c) => !c.text().includes('Right '))).toBe(true)
  })

  it('says it follows the rule above it when that one was added first', async () => {
    const one = ruleValue({ description: 'One', destination: {} })
    const two = ruleValue({ description: 'Two', destination: {} })
    const { wrapper } = await answered([
      item({ kind: 'rule', value: one, placeAfter: 'top' }),
      item({ kind: 'rule', value: two, placeAfter: 'top' }),
    ])
    const review = () => wrapper.findAll('button').filter((b) => b.text() === 'Review and add')
    await must(review()[0]).trigger('click')
    await wrapper.get('#rule-form').trigger('submit')
    expect(must(wrapper.findAll('li[aria-label]')[1]).text()).toContain(
      'Right after the rule above it in this answer.',
    )
  })

  it('keeps the order of rules that were to follow the same rule, now gone', async () => {
    const one = ruleValue({ description: 'One', destination: {} })
    const two = ruleValue({ description: 'Two', destination: {} })
    const { wrapper } = await answered([
      item({ kind: 'rule', value: one, placeAfter: 'gone' }),
      item({ kind: 'rule', value: two, placeAfter: 'gone' }),
    ])
    const review = () => wrapper.findAll('button').filter((b) => b.text() === 'Review and add')
    await must(review()[1]).trigger('click')
    await wrapper.get('#rule-form').trigger('submit')
    expect(must(wrapper.findAll('li[aria-label]')[0]).text()).toContain(
      'Right before the rule below it in this answer.',
    )
  })
})
