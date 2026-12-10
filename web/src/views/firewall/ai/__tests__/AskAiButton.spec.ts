import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { api } from '@/lib/api'
import type { AiSettingsReply } from '@/lib/types.gen'
import { useAuthStore } from '@/stores/auth'
import { sessionOf } from '@/test/fixtures'
import AskAiButton from '@/views/firewall/ai/AskAiButton.vue'

const settings = (over: Partial<AiSettingsReply> = {}): AiSettingsReply => ({
  enabled: true,
  ready: true,
  model: 'acme/model-a',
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

  it('is not there when it is off, has no key, or the model is refused', async () => {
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
