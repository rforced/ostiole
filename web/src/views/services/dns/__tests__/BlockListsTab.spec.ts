import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { api } from '@/lib/api'
import type { AIService, BlockingState } from '@/lib/types.gen'
import { useConfigStore } from '@/stores/config'
import { configOf } from '@/test/fixtures'
import BlockListsTab from '@/views/services/dns/BlockListsTab.vue'

vi.mock('@/lib/api', async () => {
  const actual = await vi.importActual<typeof import('@/lib/api')>('@/lib/api')
  return {
    ...actual,
    api: {
      ...actual.api,
      blocking: { ...actual.api.blocking, status: vi.fn(), aiServices: vi.fn(), catalog: vi.fn() },
    },
  }
})

const SERVICES: AIService[] = [
  { id: 'chatgpt', name: 'ChatGPT', kind: 'assistant', domains: ['chatgpt.com', 'oaistatic.com'] },
  { id: 'poe', name: 'Poe', kind: 'assistant', domains: ['poe.com'] },
]

const stubs = {
  RouterLink: true,
  BlockListDialog: { props: ['open', 'list', 'services', 'servicesError'], template: '<div />' },
  ListContentsDialog: true,
}

async function tab(lists: unknown[] = []) {
  vi.mocked(api.blocking.status).mockResolvedValue({ lists } as unknown as BlockingState)
  const cfg = configOf({
    services: { dns: { enabled: true } },
    blocking: {
      enabled: true,
      lists: [{ name: 'ai', description: 'Chat', enabled: true, aiServices: ['poe', 'chatgpt'] }],
      enforce: {},
    },
  })
  const config = useConfigStore()
  config.saved = JSON.parse(JSON.stringify(cfg)) as typeof cfg
  config.replaceDraft(cfg)
  config.loaded = true
  const wrapper = mount(BlockListsTab, { global: { stubs } })
  await flushPromises()
  return wrapper
}

describe('BlockListsTab with a list of AI services', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  it('shows the services as the source, their names counted, and built in as the fetch', async () => {
    vi.mocked(api.blocking.aiServices).mockResolvedValue(SERVICES)
    const row = (await tab()).get('tbody tr')
    expect(row.get('[data-label="Source"]').text()).toBe('AI services: Poe, ChatGPT')
    expect(row.get('[data-label="Names"]').text()).toBe('3')
    expect(row.get('[data-label="Fetched"]').text()).toBe('built in')
    expect(row.find('button[aria-label$="names on ai"]').exists()).toBe(false)
  })

  it('counts nothing until the services are read, and reads them again for the dialog', async () => {
    vi.mocked(api.blocking.aiServices).mockRejectedValue(new Error('the router did not answer'))
    const wrapper = await tab()
    const row = wrapper.get('tbody tr')
    expect(row.get('[data-label="Names"]').text()).toBe('—')
    expect(row.get('[data-label="Source"]').text()).toBe('AI services: poe, chatgpt')

    vi.mocked(api.blocking.aiServices).mockResolvedValue(SERVICES)
    await row
      .findAll('button')
      .find((b) => b.text() === 'Edit')
      ?.trigger('click')
    await flushPromises()
    expect(api.blocking.aiServices).toHaveBeenCalledTimes(2)
    expect(row.get('[data-label="Names"]').text()).toBe('3')
  })

  // The router still runs the fetched list the draft replaced.
  it('shows nothing of a fetched list whose name it took', async () => {
    vi.mocked(api.blocking.aiServices).mockRejectedValue(new Error('the router did not answer'))
    const wrapper = await tab([
      { name: 'ai', enabled: true, domains: 120000, format: 'hosts', stale: false },
    ])
    const row = wrapper.get('tbody tr')
    expect(row.get('[data-label="Names"]').text()).toBe('—')
    expect(row.get('[data-label="Source"]').text()).not.toContain('read as')
  })
})
