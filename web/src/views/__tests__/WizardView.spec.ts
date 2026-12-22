import { flushPromises, mount } from '@vue/test-utils'
import type { VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { createMemoryHistory, createRouter } from 'vue-router'

import { ApiError, api } from '@/lib/api'
import { applyWithConfirm } from '@/lib/apply'
import type { Config, HostReport, LiveLink, TailscaleStatus } from '@/lib/types.gen'
import { useAuthStore } from '@/stores/auth'
import { configOf, fixture, must, sessionOf } from '@/test/fixtures'
import WizardView from '@/views/WizardView.vue'

vi.mock('@/lib/api', () => ({
  api: {
    interfaces: { live: vi.fn() },
    host: { status: vi.fn() },
    config: { starter: vi.fn() },
    tailscale: { status: vi.fn() },
  },
  ApiError: class ApiError extends Error {
    issues = []
    constructor(
      public status: number,
      message: string,
    ) {
      super(message)
    }
  },
}))

vi.mock('@/lib/apply', () => ({ applyWithConfirm: vi.fn() }))

const link = (name: string, addresses: string[]) =>
  fixture<LiveLink>({ name, kind: 'ethernet', carrier: true, addresses })

const eth0 = link('eth0', ['192.0.2.10/24'])
const eth1 = link('eth1', [])
const eth2 = link('eth2', ['198.51.100.2/24'])

/** What the router answers for one interface: one zone, the link's addressing, Quad9. */
function singleReply(
  over: Partial<Config['system']> = {},
  sources: string[] = [],
  link: Partial<NonNullable<Config['interfaces']>[number]> = {},
  gateways: Config['gateways'] = [],
) {
  return configOf({
    version: 17,
    system: {
      hostname: 'vps',
      dnsServers: ['9.9.9.9', '149.112.112.112'],
      management: { webPort: 9443, sshPort: 22, sshPasswords: false },
      ...over,
    },
    zones: [
      {
        name: 'wan',
        description: 'Internet',
        external: true,
        antiLockout: { enabled: true, ...(sources.length ? { sources } : {}) },
      },
    ],
    interfaces: [
      {
        name: 'eth0',
        zone: 'wan',
        enabled: true,
        ipv4: { mode: 'static', address: '192.0.2.10/24' },
        ipv6: { mode: 'slaac' },
        ...link,
      },
    ],
    gateways,
    rules: [],
  })
}

/** The host report of a router whose old manager still has the addresses. */
const heldByManager = fixture<HostReport>({
  root: true,
  network: {
    backend: 'networkd',
    networkd: 'inactive',
    owned: false,
    managers: ['NetworkManager'],
    pending: false,
  },
})

async function page(links: LiveLink[], address = '203.0.113.9', addressLocal = false) {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/wizard', component: WizardView },
      { path: '/', component: { template: '<p />' } },
    ],
  })
  await router.push('/wizard')
  await router.isReady()
  vi.mocked(api.interfaces.live).mockResolvedValue(links)
  useAuthStore().user = sessionOf({ username: 'admin', role: 'admin', address, addressLocal })
  const wrapper = mount(WizardView, { global: { plugins: [router] } })
  await flushPromises()
  return wrapper
}

const radio = (w: VueWrapper, label: 'Router' | 'Single interface') =>
  w.get<HTMLInputElement>(label === 'Router' ? '#mode-router' : '#mode-single')

async function choose(w: VueWrapper, label: 'Router' | 'Single interface') {
  await radio(w, label).setValue(true)
}

const preview = async (w: VueWrapper) => {
  await w.get('form').trigger('submit')
  await flushPromises()
}

beforeEach(() => {
  setActivePinia(createPinia())
  vi.clearAllMocks()
  vi.mocked(api.host.status).mockResolvedValue(fixture<HostReport>({ root: true, network: {} }))
  vi.mocked(api.config.starter).mockResolvedValue(singleReply())
  vi.mocked(api.tailscale.status).mockResolvedValue(tailscaleOn(false))
})

/** Tailscale as a router reports it, with the last apply having left it on or not. */
const tailscaleOn = (applied: boolean, viaTailnet = false) =>
  fixture<TailscaleStatus>({
    package: { state: applied ? 'installed' : 'absent', origin: 'tailscale', applied },
    viaTailnet,
  })

describe('WizardView modes', () => {
  it('offers the router first when the box has several links', async () => {
    const w = await page([eth0, eth1])
    expect(radio(w, 'Router').element.checked).toBe(true)
    expect(radio(w, 'Router').attributes('disabled')).toBeUndefined()
    expect(w.find('#lan').exists()).toBe(true)
    expect(w.find('#single-interface').exists()).toBe(false)
    expect(w.text()).toContain('A LAN and a WAN on separate interfaces.')
  })

  it('preselects the single interface for the only link, and leaves the router no way in', async () => {
    const w = await page([eth0])
    expect(radio(w, 'Single interface').element.checked).toBe(true)
    expect(radio(w, 'Router').attributes('disabled')).toBeDefined()
    expect(w.find('#lan').exists()).toBe(false)
    expect(w.find('#lan-address').exists()).toBe(false)
    expect(w.text()).not.toContain('Allow management from the WAN')
    expect(w.text()).not.toContain('Run DHCP and DNS')
    expect(w.get<HTMLSelectElement>('#single-interface').element.value).toBe('eth0')
    expect(w.text()).toContain('The web UI and SSH stay open on this interface.')
  })

  // A VPS with one NIC and a tunnel is still a server with one interface.
  it('leaves out the tunnels, dialled links and bridge ports no interface can be set up on', async () => {
    const w = await page([
      eth0,
      fixture<LiveLink>({ name: 'wg0', kind: 'wireguard', addresses: ['10.66.0.1/24'] }),
      fixture<LiveLink>({ name: 'tailscale0', kind: 'tun', addresses: ['100.64.0.7/32'] }),
      fixture<LiveLink>({ name: 'ppp0', kind: 'ppp', addresses: ['203.0.113.5/32'] }),
      fixture<LiveLink>({ name: 'eth1', kind: 'ethernet', master: 'br0', addresses: [] }),
      fixture<LiveLink>({ name: 'lo', kind: 'loopback', addresses: ['127.0.0.1/8'] }),
    ])
    expect(radio(w, 'Single interface').element.checked).toBe(true)
    expect(radio(w, 'Router').attributes('disabled')).toBeDefined()
    const options = w.findAll('#single-interface option').map((o) => o.attributes('value'))
    expect(options).toEqual(['', 'eth0'])
  })

  // The seed refuses every tun link, not only Tailscale's, so the picker offers none.
  it('leaves out a tun link whatever it is called', async () => {
    const w = await page([
      eth0,
      fixture<LiveLink>({ name: 'tun0', kind: 'tun', addresses: ['10.8.0.1/24'] }),
    ])
    expect(radio(w, 'Single interface').element.checked).toBe(true)
    const options = w.findAll('#single-interface option').map((o) => o.attributes('value'))
    expect(options).toEqual(['', 'eth0'])
  })

  it('offers the same links for the router', async () => {
    const w = await page([
      eth0,
      eth2,
      fixture<LiveLink>({ name: 'wg0', kind: 'wireguard', addresses: ['10.66.0.1/24'] }),
    ])
    expect(radio(w, 'Router').element.checked).toBe(true)
    const options = w.findAll('#wan option').map((o) => o.attributes('value'))
    expect(options).toEqual(['', 'eth0', 'eth2'])
  })

  it('asks for the router as it always did', async () => {
    const w = await page([eth0, eth2])
    await w.get('#hostname').setValue('edge')
    await w.get('#lan-address').setValue('192.168.50.1/24')
    await preview(w)
    expect(api.config.starter).toHaveBeenCalledWith({
      hostname: 'edge',
      lan: 'eth2',
      lanAddress: '192.168.50.1/24',
      wan: 'eth0',
      managementFromWan: false,
      services: true,
    })
  })
})

/** What the router answers for a lan and a wan, with management from the WAN or not. */
const routerReply = (fromWan: boolean) =>
  configOf({
    version: 19,
    system: { hostname: 'edge', management: { webPort: 9443, sshPort: 22, sshPasswords: false } },
    zones: [
      { name: 'wan', description: 'Internet', external: true, antiLockout: { enabled: fromWan } },
      { name: 'lan', description: 'Local network', antiLockout: { enabled: true } },
    ],
    interfaces: [],
    gateways: [],
    rules: [],
  })

describe('WizardView router', () => {
  it('drops a preview when the WAN is changed, so Apply never sends the other link', async () => {
    vi.mocked(api.config.starter).mockResolvedValue(routerReply(false))
    const w = await page([eth0, eth1, eth2])
    await preview(w)
    expect(w.text()).toContain('What Will Be Applied')
    await w.get('#wan').setValue('eth1')
    expect(w.text()).not.toContain('What Will Be Applied')
  })

  it('says management stays open from the WAN when it does', async () => {
    vi.mocked(api.config.starter).mockResolvedValue(routerReply(true))
    const w = await page([eth0, eth2])
    await preview(w)
    expect(w.text()).toContain('stay open from the LAN and the WAN.')
  })

  it('says management stays open from the LAN only', async () => {
    vi.mocked(api.config.starter).mockResolvedValue(routerReply(false))
    const w = await page([eth0, eth2])
    await preview(w)
    expect(w.text()).toContain('stay open from the LAN.')
  })

  it('offers a VLAN, bridge or bond by its shape, and not a bridge of containers', async () => {
    const w = await page([
      eth0,
      fixture<LiveLink>({ name: 'eth3', kind: 'ethernet', master: 'bond0', addresses: [] }),
      fixture<LiveLink>({
        name: 'bond0',
        kind: 'bond',
        bondMode: '802.3ad',
        carrier: true,
        addresses: [],
      }),
      fixture<LiveLink>({
        name: 'bond0.10',
        kind: 'vlan',
        parent: 'bond0',
        vlanId: 10,
        carrier: true,
        addresses: ['203.0.113.2/24'],
      }),
      fixture<LiveLink>({
        name: 'docker0',
        kind: 'bridge',
        carrier: false,
        addresses: ['198.51.100.1/24'],
      }),
    ])
    const options = w.findAll('#lan option').map((o) => o.text())
    expect(options).toContain('bond0 (802.3ad bond of eth3, up, no address)')
    expect(options).toContain('bond0.10 (VLAN 10 on bond0, up, 203.0.113.2/24)')
    expect(options.some((o) => o.startsWith('docker0'))).toBe(false)
  })

  it('shows the shape of each interface and what a supporting link is under', async () => {
    const reply = routerReply(false)
    const none = { enabled: true, ipv4: { mode: 'none' }, ipv6: { mode: 'none' } } as const
    reply.interfaces = [
      {
        name: 'eth0',
        zone: 'lan',
        enabled: true,
        ipv4: { mode: 'static', address: '192.168.1.1/24' },
        ipv6: { mode: 'none' },
      },
      {
        name: 'bond0.10',
        zone: 'wan',
        enabled: true,
        ipv4: { mode: 'dhcp' },
        ipv6: { mode: 'slaac' },
        vlan: { parent: 'bond0', id: 10 },
      },
      { name: 'bond0', ...none, bond: { members: ['eth2', 'eth3'], mode: '802.3ad' } },
    ]
    vi.mocked(api.config.starter).mockResolvedValue(reply)
    const w = await page([eth0, eth2])
    await preview(w)
    const items = w.findAll('li').map((li) => li.text().replace(/\s+/g, ' '))
    expect(items).toContain('eth0 in lan: IPv4 static 192.168.1.1/24, IPv6 none')
    expect(items).toContain('bond0.10 (VLAN 10 on bond0) in wan: IPv4 dhcp, IPv6 slaac')
    expect(items).toContain('bond0 (802.3ad bond of eth2, eth3): under bond0.10')
  })
})

describe('WizardView single interface', () => {
  it('sends no DNS servers or sources unless they were typed', async () => {
    const w = await page([eth1, eth0])
    await choose(w, 'Single interface')
    // The interface that has an address is the one offered.
    expect(w.get<HTMLSelectElement>('#single-interface').element.value).toBe('eth0')
    await preview(w)
    expect(api.config.starter).toHaveBeenCalledTimes(1)
    expect(vi.mocked(api.config.starter).mock.calls[0]?.[0]).toStrictEqual({
      hostname: '',
      lan: '',
      lanAddress: '',
      wan: 'eth0',
      managementFromWan: true,
      services: false,
    })
  })

  it('sends the lists as typed, split on commas and spaces', async () => {
    const w = await page([eth0])
    await w.get('#dns-servers').setValue('192.0.2.53, 2001:db8::53')
    await w.get('#management-sources').setValue('198.51.100.7  203.0.113.0/24,2001:db8::/32')
    await preview(w)
    expect(vi.mocked(api.config.starter).mock.calls[0]?.[0]).toMatchObject({
      wan: 'eth0',
      dnsServers: ['192.0.2.53', '2001:db8::53'],
      managementSources: ['198.51.100.7', '203.0.113.0/24', '2001:db8::/32'],
    })
  })

  it('says whose address the list would have to hold', async () => {
    const w = await page([eth0], '198.51.100.7')
    expect(w.text()).toContain(
      'Empty means any address. Yours is 198.51.100.7, and a list needs one that does not change.',
    )
    expect(w.text()).toContain("Empty means Quad9. The router's own lookups go there, unencrypted.")
  })

  // A tunnel or the bundled proxy arrives from the router itself, which the router says: no source can match that.
  it.each([
    ['127.0.0.1', true],
    ['::1', true],
    ['::ffff:127.0.0.1', true],
    // A tunnel to the router's own address arrives from it.
    ['192.0.2.10', true],
    ['', false],
  ])(
    'does not offer %j as the address of the admin, and says the router cannot see it',
    async (address, local) => {
      const w = await page([eth0], address, local)
      expect(w.text()).toContain(
        'Empty means any address. The router cannot see your address on this connection, so it cannot check that a list keeps you in.',
      )
      expect(w.text()).not.toContain('Yours is')
    },
  )

  it("still names a private address as the admin's own", async () => {
    const w = await page([eth0], '10.0.0.7')
    expect(w.text()).toContain('Yours is 10.0.0.7')
  })

  // Apply sends the preview as it is, so one made from other answers must not stay.
  it.each([
    ['the interface', '#single-interface', 'eth2'],
    ['the DNS servers', '#dns-servers', '192.0.2.53'],
    ['the sources', '#management-sources', '198.51.100.7'],
  ])('drops the preview when %s change', async (_what, field, value) => {
    const w = await page([eth0, eth2])
    await choose(w, 'Single interface')
    await preview(w)
    expect(w.text()).toContain('What Will Be Applied')
    expect(w.text()).toContain('Apply with')

    await w.get(field).setValue(value)
    expect(w.text()).not.toContain('What Will Be Applied')
    expect(w.text()).not.toContain('Apply with')
  })

  it('previews one zone, the DNS servers and where management stays open', async () => {
    const w = await page([eth0])
    await preview(w)
    const items = w.findAll('li').map((li) => li.text())
    expect(items.filter((t) => t.startsWith('Zone '))).toEqual([
      'Zone wan: Internet, external (outbound NAT), anti-lockout on',
    ])
    expect(items.some((t) => t.startsWith('Rule '))).toBe(false)
    expect(items).toContain('DNS servers: 9.9.9.9, 149.112.112.112')
    expect(items).toContain(
      'Everything else inbound is dropped. Management ports 9443 and 22 stay open on eth0, from any address.',
    )
    expect(w.text()).not.toContain('SSH accepts passwords')
  })

  it('shows the IPv6 address and the gateways the router found', async () => {
    vi.mocked(api.config.starter).mockResolvedValue(
      singleReply({}, [], { ipv6: { mode: 'static', address: '2001:db8::5/64' } }, [
        { name: 'gw_eth0', enabled: true, interface: 'eth0', address: '192.0.2.1' },
        { name: 'gw6_eth0', enabled: true, interface: 'eth0', address: 'fe80::1' },
      ]),
    )
    const w = await page([eth0])
    await preview(w)
    const items = w.findAll('li').map((li) => li.text())
    expect(items).toContain('eth0 in wan: IPv4 static 192.0.2.10/24, IPv6 static 2001:db8::5/64')
    expect(items).toContain('Gateway gw_eth0 (192.0.2.1): measured at its next hop')
    expect(items).toContain('Gateway gw6_eth0 (fe80::1): measured at its next hop')
  })

  it('shows the host part a SLAAC address is kept by', async () => {
    vi.mocked(api.config.starter).mockResolvedValue(
      singleReply({}, [], { ipv6: { mode: 'slaac', token: '::1a2b:3c4d' } }, [
        { name: 'gw_eth0', enabled: true, interface: 'eth0' },
      ]),
    )
    const w = await page([eth0])
    await preview(w)
    const items = w.findAll('li').map((li) => li.text())
    expect(items).toContain(
      'eth0 in wan: IPv4 static 192.0.2.10/24, IPv6 slaac with host part ::1a2b:3c4d',
    )
    expect(items).toContain('Gateway gw_eth0: measured at its next hop')
  })

  it('previews a source list as the limit', async () => {
    vi.mocked(api.config.starter).mockResolvedValue(
      singleReply({}, ['198.51.100.7', '203.0.113.0/24']),
    )
    const w = await page([eth0])
    await preview(w)
    expect(w.text()).toContain(
      'stay open on eth0, from 198.51.100.7, 203.0.113.0/24 (IPv6 closed).',
    )
  })

  it.each([
    [['2001:db8::/32'], 'from 2001:db8::/32 (IPv4 closed).'],
    [['198.51.100.7', '2001:db8::/32'], 'from 198.51.100.7, 2001:db8::/32.'],
  ])('words a list of one family as the Rules page does: %j', async (sources, words) => {
    vi.mocked(api.config.starter).mockResolvedValue(singleReply({}, sources))
    const w = await page([eth0])
    await preview(w)
    expect(w.text()).toContain(words)
  })

  it('warns when SSH takes passwords', async () => {
    vi.mocked(api.config.starter).mockResolvedValue(
      singleReply({ management: { webPort: 9443, sshPort: 22, sshPasswords: true } }),
    )
    const w = await page([eth0])
    await preview(w)
    expect(w.text()).toContain(
      'SSH accepts passwords here. Turn that off under System › General once a key works.',
    )
  })

  it('shows the refusal of a link with no route', async () => {
    const refused = new ApiError(400, 'eth0 has no default route')
    vi.mocked(api.config.starter).mockRejectedValue(refused)
    const w = await page([eth0])
    await preview(w)
    expect(w.get('[role="alert"]').text()).toContain('eth0 has no default route')
    expect(w.text()).not.toContain('What Will Be Applied')
  })

  it('clears the issues of a refused apply when the next one fails another way', async () => {
    const refused = Object.assign(new ApiError(400, 'refused'), {
      issues: [{ path: 'zones[0]', message: 'not allowed' }],
    })
    vi.mocked(applyWithConfirm)
      .mockRejectedValueOnce(refused)
      .mockRejectedValueOnce(new Error('connection lost'))
    const w = await page([eth0])
    await preview(w)
    const apply = () => must(w.findAll('button').find((b) => b.text().startsWith('Apply with')))
    await apply().trigger('click')
    await flushPromises()
    expect(w.get('[role="alert"]').text()).toContain('zones[0]: not allowed')
    await apply().trigger('click')
    await flushPromises()
    expect(w.get('[role="alert"]').text()).toContain('connection lost')
    expect(w.get('[role="alert"]').text()).not.toContain('zones[0]')
  })

  it('drops a preview when the other way is chosen', async () => {
    const w = await page([eth0, eth2])
    await choose(w, 'Single interface')
    await preview(w)
    expect(w.text()).toContain('What Will Be Applied')
    await choose(w, 'Router')
    expect(w.text()).not.toContain('What Will Be Applied')
  })
})

describe('WizardView handover notice', () => {
  const apply = (w: VueWrapper) =>
    must(w.findAll('button').find((b) => b.text().startsWith('Apply with')))

  it.each([
    ['router', [eth2, eth1]],
    ['single interface', [eth0]],
  ] satisfies [string, LiveLink[]][])(
    'says who has the addresses in %s mode and still lets the apply go',
    async (_, links) => {
      vi.mocked(api.host.status).mockResolvedValue(heldByManager)
      const w = await page(links)
      expect(w.text()).toContain('Addressing is still with NetworkManager')
      if (w.find('#lan-address').exists()) await w.get('#lan-address').setValue('192.168.50.1/24')
      await preview(w)
      expect(apply(w).attributes('disabled')).toBeUndefined()
    },
  )

  it('shows no notice and still works when the host will not say', async () => {
    vi.mocked(api.host.status).mockRejectedValue(new Error('no'))
    const w = await page([eth0])
    expect(w.text()).not.toContain('Addressing is still with')
    await preview(w)
    expect(w.text()).toContain('What Will Be Applied')
  })
})

describe('WizardView old node', () => {
  const OLD_NODE = 'Tailscale is running on this router from an earlier setup.'

  it('says an apply logs out a node from an earlier setup', async () => {
    vi.mocked(api.tailscale.status).mockResolvedValue(tailscaleOn(true))
    const w = await page([eth0])
    await preview(w)
    expect(api.tailscale.status).toHaveBeenCalledTimes(1)
    expect(w.text()).toContain(OLD_NODE)
    expect(w.text()).toContain(
      'Applying this logs it out and deletes its node key once the apply is confirmed, then removes Tailscale.',
    )
    expect(w.text()).not.toContain('cannot be confirmed from here')
  })

  it('adds that the apply cannot be confirmed from a tailnet address', async () => {
    vi.mocked(api.tailscale.status).mockResolvedValue(tailscaleOn(true, true))
    const w = await page([eth0])
    await preview(w)
    expect(w.text()).toContain(OLD_NODE)
    expect(w.text()).toContain('This apply cannot be confirmed from here. Use another address.')
  })

  it('says nothing when the last apply left Tailscale off', async () => {
    const w = await page([eth0])
    await preview(w)
    expect(w.text()).toContain('What Will Be Applied')
    expect(w.text()).not.toContain(OLD_NODE)
  })

  it('says nothing, and still previews, when the status will not be read', async () => {
    vi.mocked(api.tailscale.status).mockRejectedValue(new Error('no'))
    const w = await page([eth0])
    await preview(w)
    expect(w.text()).toContain('What Will Be Applied')
    expect(w.text()).not.toContain(OLD_NODE)
  })
})
