import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { configOf } from '@/test/fixtures'
import { useConfigStore } from '@/stores/config'
import EventsTab from '@/views/services/proxy/EventsTab.vue'
import RequestsTab from '@/views/services/proxy/RequestsTab.vue'

vi.mock('@/lib/api', () => ({
  ApiError: class ApiError extends Error {},
  api: {
    proxy: {
      status: vi.fn(() => Promise.resolve({ installed: true, running: true })),
      events: vi.fn(() => Promise.resolve({ entries: [], more: false, held: 0 })),
      requests: vi.fn(() => Promise.resolve({ entries: [], more: false, held: 0 })),
      clearEvents: vi.fn(),
      clearRequests: vi.fn(),
    },
    systemStats: vi.fn(() => Promise.resolve({ memTotal: 0 })),
    logFiles: vi.fn(() => Promise.resolve({ enabled: false, logs: [] })),
    logLimits: vi.fn(() => Promise.resolve({ memTotal: 0, ceilings: {} })),
  },
}))

class FakeSource {
  onmessage: (e: { data: string }) => void = () => undefined
  close() {}
}

const RouterLinkStub = {
  props: ['to'],
  template: '<a :href="to"><slot /></a>',
}

describe('Proxy log Analyse links', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    vi.stubGlobal('EventSource', FakeSource)
  })

  it('shows Analyse link in EventsTab card actions', async () => {
    const config = useConfigStore()
    const cfg = configOf({ services: { proxy: { enabled: true } } })
    config.replaceDraft(cfg)
    config.saved = structuredClone(cfg)

    const w = mount(EventsTab, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    const link = w.find('a[href="/diagnostics/log-analysis"]')
    expect(link.exists()).toBe(true)
    expect(link.text()).toBe('Analyse')
  })

  it('shows Analyse link in RequestsTab only when log level records requests', async () => {
    const config = useConfigStore()
    const warnCfg = configOf({ system: { logging: { level: 'warning' } } })
    config.replaceDraft(warnCfg)
    config.saved = structuredClone(warnCfg)

    let w = mount(RequestsTab, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    expect(w.find('a[href="/diagnostics/log-analysis"]').exists()).toBe(false)

    const infoCfg = configOf({ system: { logging: { level: 'info' } } })
    config.replaceDraft(infoCfg)
    config.saved = structuredClone(infoCfg)
    w = mount(RequestsTab, { global: { stubs: { RouterLink: RouterLinkStub } } })
    await flushPromises()
    const link = w.find('a[href="/diagnostics/log-analysis"]')
    expect(link.exists()).toBe(true)
    expect(link.text()).toBe('Analyse')
  })
})
