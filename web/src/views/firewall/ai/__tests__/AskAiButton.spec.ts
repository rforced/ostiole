import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { api } from '@/lib/api'
import type { AiAskReply, AiSettingsReply } from '@/lib/types.gen'
import { useAiStore } from '@/stores/ai'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { emptyConfig, must, rule, sessionOf } from '@/test/fixtures'
import AskAiButton from '@/views/firewall/ai/AskAiButton.vue'

const settings = (over: Partial<AiSettingsReply> = {}): AiSettingsReply => ({
  enabled: true,
  ready: true,
  model: 'acme/model-a',
  host: 'api.example.com',
  ...over,
})

async function open(role: string, reply: AiSettingsReply | Error) {
  useAuthStore().user = sessionOf({ username: 'u', role })
  const read = vi.spyOn(api.ai, 'settings')
  if (reply instanceof Error) read.mockRejectedValue(reply)
  else read.mockResolvedValue(reply)
  const wrapper = mount(AskAiButton, { global: { stubs: { AskAiDialog: true } } })
  await flushPromises()
  return { wrapper, read }
}

describe('AskAiButton', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.restoreAllMocks()
  })

  it('is there for an operator and an admin when the assistant is ready', async () => {
    for (const role of ['operator', 'admin']) {
      setActivePinia(createPinia())
      const { wrapper } = await open(role, settings())
      expect(wrapper.text()).toContain('Ask AI')
    }
  })

  it('is not there when it is off or not ready', async () => {
    for (const reply of [settings({ enabled: false, ready: false }), settings({ ready: false })]) {
      setActivePinia(createPinia())
      const { wrapper } = await open('admin', reply)
      expect(wrapper.text()).toBe('')
    }
  })

  it('is not there for a viewer, who asks the router nothing', async () => {
    const { wrapper, read } = await open('viewer', settings())
    expect(wrapper.text()).toBe('')
    expect(read).not.toHaveBeenCalled()
  })

  it('shows nothing when the router has no assistant to ask', async () => {
    const { wrapper } = await open('admin', new Error('the AI assistant is not available'))
    expect(wrapper.text()).toBe('')
  })

  it('reads the settings once, however many pages mount it', async () => {
    const { read } = await open('operator', settings())
    mount(AskAiButton, { global: { stubs: { AskAiDialog: true } } })
    await flushPromises()
    expect(read).toHaveBeenCalledTimes(1)
  })
})

describe('AskAiButton with its dialog', () => {
  const stubs = {
    AppDialog: {
      props: ['open', 'title', 'description'],
      template: '<div v-if="open" :data-title="title"><slot /><slot name="footer" /></div>',
    },
    CountryPicker: true,
  }
  const button = (wrapper: ReturnType<typeof mount>, label: string) =>
    must(wrapper.findAll('button').find((b) => b.text() === label))
  const proposal: AiAskReply = {
    status: 'proposal',
    model: 'acme/model-a',
    truncated: false,
    masked: [],
    explanation: 'Lets lan print.',
    items: [1, 2].map((n) => ({
      kind: 'rule',
      value: {
        id: '',
        enabled: true,
        zone: 'lan',
        action: 'accept',
        protocol: 'tcp',
        source: {},
        destination: {},
        description: `Printing ${n}`,
      },
      flags: [],
      invented: [],
    })),
  }

  beforeEach(() => {
    setActivePinia(createPinia())
    vi.restoreAllMocks()
  })

  async function reviewing() {
    const config = useConfigStore()
    const cfg = {
      ...emptyConfig(),
      zones: [{ name: 'lan' }],
      rules: [rule({ id: 'r1', zone: 'lan' })],
    }
    config.saved = cfg
    config.replaceDraft(cfg)
    useAuthStore().user = sessionOf({ username: 'op', role: 'operator' })
    vi.spyOn(api.ai, 'settings').mockResolvedValue(settings())
    vi.spyOn(api.ai, 'ask').mockResolvedValue(proposal)
    const wrapper = mount(AskAiButton, { global: { stubs }, attachTo: document.body })
    await flushPromises()
    await button(wrapper, 'Ask AI').trigger('click')
    await wrapper.get('#ai-question').setValue('let lan print')
    await button(wrapper, 'Ask').trigger('click')
    await flushPromises()
    return wrapper
  }

  it('stays for the rest of an answer when the assistant is turned off during a review', async () => {
    const wrapper = await reviewing()
    expect(wrapper.text()).toContain('From the Model')

    await button(wrapper, 'Review and add').trigger('click')
    vi.mocked(api.ai.settings).mockResolvedValue(settings({ enabled: false, ready: false }))
    await button(wrapper, 'Cancel').trigger('click')
    await flushPromises()

    expect(useAiStore().ready).toBe(false)
    expect(wrapper.text()).toContain('From the Model')
    expect(wrapper.text()).toContain('The AI assistant is turned off.')
    expect(wrapper.findAll('button').filter((b) => b.text() === 'Review and add')).toHaveLength(2)
    wrapper.unmount()
  })

  it('keeps its button for that answer, and lets go of everything once it is dismissed', async () => {
    const wrapper = await reviewing()
    vi.mocked(api.ai.settings).mockResolvedValue(settings({ enabled: false, ready: false }))
    await useAiStore().loadSettings()
    await flushPromises()
    await button(wrapper, 'Close').trigger('click')
    expect(wrapper.text()).toContain('Ask AI')

    await button(wrapper, 'Ask AI').trigger('click')
    expect(wrapper.text()).toContain('From the Model')
    await button(wrapper, 'Ask again').trigger('click')
    await button(wrapper, 'Cancel').trigger('click')
    await flushPromises()
    expect(wrapper.text()).toBe('')
    wrapper.unmount()
  })
})
