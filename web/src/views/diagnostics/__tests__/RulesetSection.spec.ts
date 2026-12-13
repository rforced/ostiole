import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { api } from '@/lib/api'
import type { AiSettingsReply } from '@/lib/types.gen'
import { useAiStore } from '@/stores/ai'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { emptyConfig, must, sessionOf } from '@/test/fixtures'
import RulesetSection from '@/views/diagnostics/RulesetSection.vue'

vi.mock('@/lib/api', () => ({
  api: {
    ai: { settings: vi.fn() },
    config: { get: vi.fn(), diff: vi.fn(), check: vi.fn() },
    ruleset: vi.fn(),
  },
  ApiError: class ApiError extends Error {},
}))

// The explanation is drawn in its own spec; here only what the section asks of it.
const stubs = {
  ExplainDialog: {
    props: ['kind', 'target', 'open'],
    template: '<div data-explain :data-kind="kind" :data-target="target" :data-open="open" />',
  },
}

const assistant = (over: Partial<AiSettingsReply> = {}): AiSettingsReply => ({
  enabled: true,
  ready: true,
  model: 'acme/model-a',
  host: 'api.example.com',
  ...over,
})

async function mountSection(role: string, reply: AiSettingsReply | Error, draft = true) {
  setActivePinia(createPinia())
  useAuthStore().user = sessionOf({ username: 'u', role })
  if (reply instanceof Error) vi.mocked(api.ai.settings).mockRejectedValue(reply)
  else vi.mocked(api.ai.settings).mockResolvedValue(reply)
  if (draft) {
    const config = useConfigStore()
    config.saved = emptyConfig()
    config.replaceDraft(emptyConfig())
  }
  const wrapper = mount(RulesetSection, { global: { stubs } })
  await flushPromises()
  return wrapper
}

const explainButton = (wrapper: ReturnType<typeof mount>) =>
  wrapper.findAll('button').find((b) => b.text() === 'Explain the system rules')

describe('RulesetSection Explain', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('offers Explain the system rules to an operator and an admin, and reads the assistant', async () => {
    for (const role of ['operator', 'admin']) {
      const wrapper = await mountSection(role, assistant())
      expect(explainButton(wrapper)?.element.disabled).toBe(false)
    }
    expect(api.ai.settings).toHaveBeenCalledTimes(2)
  })

  it('offers nothing to a viewer, who does not read the assistant', async () => {
    const wrapper = await mountSection('viewer', assistant())
    expect(explainButton(wrapper)).toBeUndefined()
    expect(api.ai.settings).not.toHaveBeenCalled()
  })

  it('offers nothing while the assistant is off or not set up, or when the router has none', async () => {
    for (const reply of [
      assistant({ enabled: false, ready: false }),
      assistant({ ready: false }),
      new Error('the AI assistant is not available'),
    ]) {
      const wrapper = await mountSection('admin', reply)
      expect(explainButton(wrapper)).toBeUndefined()
    }
  })

  it('appears when the settings arrive, and goes when the assistant is turned off', async () => {
    const wrapper = await mountSection('admin', assistant({ enabled: false, ready: false }))
    useAiStore().settings = assistant()
    await flushPromises()
    expect(explainButton(wrapper)).toBeDefined()
    useAiStore().settings = assistant({ enabled: false, ready: false })
    await flushPromises()
    expect(explainButton(wrapper)).toBeUndefined()
  })

  it('says the explanation goes by the draft, only where it is offered', async () => {
    const line =
      'Explain the system rules goes by the draft, which may differ from the ruleset shown here.'
    expect((await mountSection('admin', assistant())).text()).toContain(line)
    expect((await mountSection('viewer', assistant())).text()).not.toContain(line)
    expect(
      (await mountSection('admin', assistant({ enabled: false, ready: false }))).text(),
    ).not.toContain(line)
  })

  it('has nothing to explain without a draft', async () => {
    const wrapper = await mountSection('admin', assistant(), false)
    expect(explainButton(wrapper)?.element.disabled).toBe(true)
  })

  it('opens the explanation of the system rules', async () => {
    const wrapper = await mountSection('operator', assistant())
    expect(wrapper.find('[data-explain]').exists()).toBe(false)
    await must(explainButton(wrapper)).trigger('click')
    expect(wrapper.get('[data-explain]').attributes()).toMatchObject({
      'data-kind': 'system',
      'data-open': 'true',
    })
  })
})
