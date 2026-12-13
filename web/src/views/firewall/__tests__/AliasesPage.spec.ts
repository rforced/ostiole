import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createMemoryHistory, createRouter } from 'vue-router'

import { api } from '@/lib/api'
import type { AiSettingsReply, FeedsStatus } from '@/lib/types.gen'
import { useAiStore } from '@/stores/ai'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { emptyConfig, must, sessionOf } from '@/test/fixtures'
import AliasesPage from '@/views/firewall/AliasesPage.vue'

vi.mock('@/lib/api', () => ({
  api: {
    aliases: { feeds: vi.fn() },
    ai: { settings: vi.fn() },
    config: { get: vi.fn(), diff: vi.fn() },
  },
  ApiError: class ApiError extends Error {},
}))

// The editors and the explanation are drawn in their own specs; here only what the page asks of them.
const stubs = {
  AliasDialog: true,
  ListContentsDialog: true,
  ConfirmButton: true,
  AskAiButton: true,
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

async function mountPage(role: string, reply: AiSettingsReply | Error) {
  setActivePinia(createPinia())
  useAuthStore().user = sessionOf({ username: 'u', role })
  if (reply instanceof Error) vi.mocked(api.ai.settings).mockRejectedValue(reply)
  else vi.mocked(api.ai.settings).mockResolvedValue(reply)
  vi.mocked(api.aliases.feeds).mockResolvedValue([])
  const config = useConfigStore()
  const cfg = {
    ...emptyConfig(),
    aliases: [
      { name: 'servers', type: 'hosts' as const, entries: ['192.0.2.10'] },
      { name: 'printers', type: 'hosts' as const, entries: ['192.0.2.20'] },
    ],
  }
  config.saved = cfg
  config.replaceDraft(cfg)
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/', component: AliasesPage }],
  })
  await router.push('/')
  const wrapper = mount(AliasesPage, { global: { plugins: [router], stubs } })
  await flushPromises()
  return wrapper
}

const explainButtons = (wrapper: ReturnType<typeof mount>) =>
  wrapper.findAll('button').filter((b) => b.text() === 'Explain')

describe('AliasesPage Explain', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('offers Explain among the actions of each alias, to an operator and an admin', async () => {
    for (const role of ['operator', 'admin']) {
      const wrapper = await mountPage(role, assistant())
      expect(explainButtons(wrapper)).toHaveLength(2)
      const row = must(wrapper.findAll('tr').find((tr) => tr.text().includes('servers')))
      const actions = row.findAll('td.actions button').map((b) => b.text())
      expect(actions.indexOf('Explain')).toBeGreaterThan(-1)
      expect(actions.indexOf('Explain')).toBeLessThan(actions.indexOf('Edit'))
      expect(row.find('button[aria-label="Explain alias servers"]').exists()).toBe(true)
    }
  })

  it('offers nothing to a viewer, who does not read the assistant', async () => {
    const wrapper = await mountPage('viewer', assistant())
    expect(explainButtons(wrapper)).toHaveLength(0)
    expect(api.ai.settings).not.toHaveBeenCalled()
  })

  it('offers nothing while the assistant is off or not set up, or when the router has none', async () => {
    for (const reply of [
      assistant({ enabled: false, ready: false }),
      assistant({ ready: false }),
      new Error('the AI assistant is not available'),
    ]) {
      const wrapper = await mountPage('admin', reply)
      expect(explainButtons(wrapper)).toHaveLength(0)
    }
  })

  it('appears when the settings arrive, and goes when the assistant is turned off', async () => {
    const wrapper = await mountPage('admin', assistant({ enabled: false, ready: false }))
    useAiStore().settings = assistant()
    await flushPromises()
    expect(explainButtons(wrapper)).toHaveLength(2)
    useAiStore().settings = assistant({ enabled: false, ready: false })
    await flushPromises()
    expect(explainButtons(wrapper)).toHaveLength(0)
  })

  it('opens the explanation of that alias', async () => {
    const wrapper = await mountPage('operator', assistant())
    expect(wrapper.find('[data-explain]').exists()).toBe(false)
    await must(wrapper.find('button[aria-label="Explain alias printers"]')).trigger('click')
    expect(wrapper.get('[data-explain]').attributes()).toMatchObject({
      'data-kind': 'alias',
      'data-target': 'printers',
      'data-open': 'true',
    })
  })
})

describe('AliasesPage fetched lists', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  async function mountWith(statuses: FeedsStatus[]) {
    setActivePinia(createPinia())
    useAuthStore().user = sessionOf({ username: 'u', role: 'operator' })
    vi.mocked(api.ai.settings).mockResolvedValue(assistant({ enabled: false, ready: false }))
    vi.mocked(api.aliases.feeds).mockResolvedValue(statuses)
    const config = useConfigStore()
    const cfg = {
      ...emptyConfig(),
      aliases: ['moved', 'older', 'missing'].map((name) => ({
        name,
        type: 'hosts' as const,
        entries: [`https://lists.example.test/${name}.txt`],
      })),
    }
    config.saved = cfg
    config.replaceDraft(cfg)
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [{ path: '/', component: AliasesPage }],
    })
    await router.push('/')
    const wrapper = mount(AliasesPage, {
      global: { plugins: [router], stubs },
    })
    await flushPromises()
    return (name: string) =>
      must(wrapper.findAll('tr').find((tr) => tr.text().includes(name))).text()
  }

  const status = (alias: string, over: Partial<FeedsStatus> = {}): FeedsStatus => ({
    alias,
    sources: [],
    entries: 0,
    known: true,
    stale: false,
    ...over,
  })

  it('reads a list it does not know for its sources as not fetched, whatever its old count', async () => {
    const row = await mountWith([
      status('moved', { known: false, fetchedAt: '2026-12-01T00:00:00Z' }),
    ])
    expect(row('moved')).toContain('not fetched yet')
    expect(row('moved')).not.toContain('fetched for')
  })

  it('says beside the count when the firewall did not take the list', async () => {
    const row = await mountWith([
      status('older', {
        entries: 1200,
        loadError: 'Error: Could not process rule',
      }),
      status('missing', { entries: 12, notLoaded: true }),
    ])
    expect(row('older')).toContain('1,200 fetched')
    expect(row('older')).toContain('Not updated in the firewall: Error: Could not process rule')
    expect(row('missing')).toContain('12 fetched')
    expect(row('missing')).toContain('Not in the firewall')
    expect(row('missing')).not.toContain('Not in the firewall:')
  })
})
