import { flushPromises, mount } from '@vue/test-utils'
import type { VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { nextTick, ref } from 'vue'

import { api } from '@/lib/api'
import type { Interface, LiveLink, ServicesStatus } from '@/lib/types.gen'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { configOf, emptyConfig, fixture, iface, must, sessionOf } from '@/test/fixtures'
import InterfacesView from '@/views/InterfacesView.vue'

// The page only needs its tabs to exist; the router is not what is under
// test here.
vi.mock('@/lib/tabs', () => ({
  usePageTabs: () => ({ tabs: [], tab: ref('interfaces') }),
}))

vi.mock('@/lib/api', () => ({
  api: {
    interfaces: { live: vi.fn(), renew: vi.fn() },
    services: { status: vi.fn() },
    config: { get: vi.fn() },
  },
  ApiError: class ApiError extends Error {},
}))

// The tab wrappers have to render their slot or the tables are not there.
const slotted = { template: '<div><slot /></div>' }

const stubs = {
  AppTabs: slotted,
  TabsContent: slotted,
  ConfirmButton: true,
  InterfaceDialog: true,
  VlanDialog: true,
  PppoeDialog: true,
  AggregateDialog: true,
  ZoneDialog: true,
  RouterLink: { props: ['to'], template: '<a :href="to"><slot /></a>' },
}

describe('InterfacesView', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    vi.mocked(api.interfaces.live).mockResolvedValue([])
    vi.mocked(api.services.status).mockResolvedValue(fixture<ServicesStatus>({ pppoeSetUp: true }))
    vi.mocked(api.config.get).mockResolvedValue({
      config: configOf({ version: 3, interfaces: [], zones: [] }),
      revision: 'r1',
    })
  })

  // An apply creates and destroys real devices. Without this the table
  // keeps showing a VLAN that the apply just removed from the kernel.
  it('re-reads the live links after an apply', async () => {
    mount(InterfacesView, { global: { stubs } })
    await nextTick()
    expect(api.interfaces.live).toHaveBeenCalledTimes(1)

    useConfigStore().markApplied()
    // The re-read queues behind the first read if that is still in flight.
    await vi.waitFor(() => expect(api.interfaces.live).toHaveBeenCalledTimes(2))
  })

  /** A router with one of everything that has a page of its own. */
  function draft() {
    const given: (Partial<Interface> & { name: string })[] = [
      {
        name: 'eth1',
        zone: 'lan',
        enabled: true,
        ipv4: { mode: 'static', address: '10.0.0.1/24' },
      },
      {
        name: 'wg0',
        zone: 'lan',
        enabled: true,
        ipv4: { mode: 'static', address: '10.66.0.1/24' },
        wireguard: {
          privateKey: 'k',
          listenPort: 51820,
          peers: [{ name: 'laptop', enabled: true, publicKey: 'pk', allowedIps: [] }],
        },
      },
      {
        name: 'tailscale0',
        zone: 'tailnet',
        enabled: true,
        ipv4: { mode: 'none' },
        tailscale: { port: 41641 },
      },
      {
        name: 'ap0',
        zone: 'lan',
        enabled: true,
        ipv4: { mode: 'none' },
        wireless: { radio: 'wlp3s0', ssid: 'ostiole-lan', security: 'wpa2-wpa3' },
      },
    ]
    const interfaces = given.map(iface)
    return { ...emptyConfig(), zones: [{ name: 'lan' }, { name: 'tailnet' }], interfaces }
  }

  function rowFor(wrapper: VueWrapper, name: string) {
    return must(
      wrapper.findAll('tr').find((r) => r.find('td')?.exists() && r.text().includes(name)),
    )
  }

  // A tunnel and a tailnet node are made on their own page and deleted
  // there. Deleting from here offered a dialog that was wrong twice over:
  // it promised the device would stay, and it never listed the peers.
  it('sends a VPN interface to its own page instead of deleting it here', async () => {
    const config = useConfigStore()
    config.draft = draft()
    config.loaded = true
    const wrapper = mount(InterfacesView, { global: { stubs } })
    await flushPromises()

    for (const [name, label, to] of [
      ['wg0', 'WireGuard', '/vpn/wireguard'],
      ['tailscale0', 'Tailscale', '/vpn/tailscale'],
      ['ap0', 'Wireless', '/wireless'],
    ] satisfies [string, string, string][]) {
      const row = rowFor(wrapper, name)
      expect(row.findComponent({ name: 'ConfirmButton' }).exists()).toBe(false)
      const link = row.find('a')
      expect(link.attributes('href')).toBe(to)
      expect(link.text()).toBe(label)
    }

    // An ordinary interface is still removed from here.
    const plain = rowFor(wrapper, 'eth1')
    expect(plain.findComponent({ name: 'ConfirmButton' }).exists()).toBe(true)
    expect(rowFor(wrapper, 'ap0').text()).toContain('network "ostiole-lan" on wlp3s0')
  })

  // The router counts a link's errors over the last 72 hours; a total
  // since boot would never go away.
  it('shows a link’s recent errors under its state', async () => {
    const config = useConfigStore()
    config.draft = draft()
    config.loaded = true
    vi.mocked(api.interfaces.live).mockResolvedValue([
      fixture<LiveLink>({
        name: 'eth1',
        index: 2,
        kind: 'ether',
        up: true,
        carrier: true,
        addresses: [],
      }),
      fixture<LiveLink>({
        name: 'wg0',
        index: 3,
        kind: 'wireguard',
        up: true,
        carrier: true,
        addresses: [],
        rxErrors: 2,
        txErrors: 1,
      }),
    ])
    const wrapper = mount(InterfacesView, { global: { stubs } })
    await flushPromises()

    const link = rowFor(wrapper, 'wg0').find('td[data-label="Link"]')
    expect(link.text()).toContain('up')
    expect(link.text()).toContain('3 errors in the last 72\u00a0hours')
    expect(rowFor(wrapper, 'eth1').text()).not.toContain('error')
  })

  // A WAN that will not come up used to mean `networkctl renew` over SSH.
  // The button is only where there is a lease to renew: a static LAN has
  // none, and an interface the kernel does not have yet cannot be asked.
  it('renews the lease on a dynamic interface that exists', async () => {
    vi.useFakeTimers()
    try {
      const config = useConfigStore()
      const d = draft()
      d.interfaces.push(iface({ name: 'eth0', zone: 'wan', enabled: true, ipv4: { mode: 'dhcp' } }))
      d.interfaces.push(iface({ name: 'eth2', zone: 'wan', enabled: true, ipv4: { mode: 'dhcp' } }))
      config.draft = d
      config.loaded = true
      vi.mocked(api.interfaces.live).mockResolvedValue([
        fixture<LiveLink>({
          name: 'eth0',
          index: 2,
          kind: 'ether',
          up: true,
          carrier: true,
          addresses: [],
        }),
        fixture<LiveLink>({
          name: 'eth1',
          index: 3,
          kind: 'ether',
          up: true,
          carrier: true,
          addresses: [],
        }),
      ])
      vi.mocked(api.interfaces.renew).mockResolvedValue(undefined)
      const wrapper = mount(InterfacesView, { global: { stubs } })
      await flushPromises()

      const renewOf = (name: string) =>
        rowFor(wrapper, name)
          .findAll('button')
          .find((b) => b.text() === 'Renew')
      expect(renewOf('eth1')).toBeUndefined()
      expect(renewOf('eth2')).toBeUndefined()
      const button = renewOf('eth0')
      expect(button).toBeDefined()

      await must(button).trigger('click')
      expect(api.interfaces.renew).toHaveBeenCalledWith('eth0', false)
      expect(rowFor(wrapper, 'eth0').text()).toContain('Renewing…')
      expect(api.interfaces.live).toHaveBeenCalledTimes(1)
      await vi.advanceTimersByTimeAsync(1500)
      await flushPromises()
      // The lease has had its moment; the links are read again.
      expect(api.interfaces.live).toHaveBeenCalledTimes(2)
      expect(rowFor(wrapper, 'eth0').text()).not.toContain('Renewing…')
    } finally {
      vi.useRealTimers()
    }
  })
  // A list on the block limits who may reach the router from the zone, which
  // the badge says, and only an admin deletes a zone that holds the way in.
  it('marks a zone that limits management and keeps its Delete to an admin', async () => {
    const config = useConfigStore()
    config.draft = {
      ...emptyConfig(),
      zones: [
        { name: 'open', antiLockout: { enabled: true } },
        { name: 'limited', antiLockout: { enabled: true, sources: ['198.51.100.7'] } },
        { name: 'plain' },
      ],
    }
    config.loaded = true
    const wrapper = mount(InterfacesView, { global: { stubs } })
    await flushPromises()

    const flags = (zone: string) => rowFor(wrapper, zone).find('td[data-label="Flags"]').text()
    expect(flags('open')).toBe('anti-lockout')
    expect(flags('limited')).toBe('anti-lockout limited')
    expect(flags('plain')).toBe('')
    const locked = (zone: string) =>
      rowFor(wrapper, zone).findComponent({ name: 'ConfirmButton' }).props('disabled') as boolean
    expect(locked('limited')).toBe(true)
    expect(locked('plain')).toBe(false)

    useAuthStore().user = sessionOf({ username: 'root', role: 'admin' })
    await nextTick()
    expect(locked('limited')).toBe(false)
  })

  it('shows the no answer badge only for an internal zone with dropSilently', async () => {
    const config = useConfigStore()
    config.draft = {
      ...emptyConfig(),
      zones: [
        { name: 'lan' },
        { name: 'quiet', dropSilently: true, logDrops: true },
        { name: 'wan', external: true, dropSilently: true },
      ],
    }
    config.loaded = true
    const wrapper = mount(InterfacesView, { global: { stubs } })
    await flushPromises()

    const badges = (zone: string) =>
      rowFor(wrapper, zone)
        .findAll('td[data-label="Flags"] .badge')
        .map((b) => b.text())
    expect(badges('lan')).toEqual([])
    expect(badges('quiet')).toEqual(['no answer', 'log drops'])
    expect(badges('wan')).toEqual(['external'])
  })
})
