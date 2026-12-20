import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { api } from '@/lib/api'
import type { ForeignUnit, HostReport } from '@/lib/types.gen'
import HostPage from '@/views/system/HostPage.vue'

vi.mock('@/lib/api', () => ({
  ApiError: class extends Error {},
  api: { host: { status: vi.fn() } },
}))

function hostReport(foreignUnits?: ForeignUnit[]): HostReport {
  return {
    root: true,
    distro: 'Ubuntu 26.04',
    manager: 'apt-get',
    kernel: '6.17.0',
    units: [{ name: 'systemd-networkd.service', active: 'active', enabled: 'enabled' }],
    present: { nft: true },
    network: {
      backend: 'networkd',
      networkd: 'active',
      owned: true,
      pending: false,
      foreignUnits,
    },
    legacy: { tables: null },
    firewalled: true,
  }
}

describe('HostPage', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  it('omits the foreign networkd row when none are reported', async () => {
    vi.mocked(api.host.status).mockResolvedValue(hostReport())
    const wrapper = mount(HostPage, { global: { stubs: { HandoverNotice: true } } })
    await flushPromises()
    expect(wrapper.text()).not.toContain('Other networkd files')
  })

  it('lists active and blocked foreign networkd files with their matched links', async () => {
    vi.mocked(api.host.status).mockResolvedValue(
      hostReport([
        {
          name: '05-eth1.network',
          path: '/etc/systemd/network/05-eth1.network',
          kind: 'network',
          scope: 'etc',
          severity: 'active',
          links: ['eth1'],
        },
        {
          name: '05-eth0.network',
          path: '/etc/systemd/network/05-eth0.network',
          kind: 'network',
          scope: 'etc',
          severity: 'shadowed',
        },
      ]),
    )
    const wrapper = mount(HostPage, { global: { stubs: { HandoverNotice: true } } })
    await flushPromises()

    expect(wrapper.text()).toContain('Other networkd files')
    const items = wrapper.findAll('dd ul li')
    expect(items).toHaveLength(2)
    expect(items[0]?.get('.badge').classes()).toContain('badge-warn')
    expect(items[0]?.get('.badge').text()).toBe('active')
    expect(items[0]?.text()).toContain('/etc/systemd/network/05-eth1.network')
    expect(items[0]?.text()).toContain('(eth1)')

    expect(items[1]?.get('.badge').classes()).not.toContain('badge-warn')
    expect(items[1]?.get('.badge').text()).toBe('blocked')
    expect(items[1]?.text()).toContain('/etc/systemd/network/05-eth0.network')
  })
})
