import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { api } from '@/lib/api'
import type { Config, Gateway, GatewayStatus, TailscaleStatus } from '@/lib/types.gen'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import type { DeepPartial } from '@/test/fixtures'
import { configOf, must } from '@/test/fixtures'
import GatewayDialog from '@/views/routing/GatewayDialog.vue'

// The dialog itself teleports; the form inside it is what is under test.
const stubs = {
  AppDialog: {
    props: ['open', 'title', 'description'],
    template:
      '<div><p class="description">{{ description }}</p><slot /><slot name="footer" /></div>',
  },
}

function open(
  gateway: Gateway | null = null,
  more: DeepPartial<Config> = {},
  status: GatewayStatus | null = null,
) {
  const config = useConfigStore()
  config.replaceDraft(
    configOf({
      version: 12,
      ...more,
      zones: [
        { name: 'wan', external: true },
        { name: 'vpn', external: true },
        { name: 'tailnet' },
      ],
      interfaces: [
        {
          name: 'eth0',
          zone: 'wan',
          enabled: true,
          ipv4: { mode: 'dhcp' },
          ipv6: { mode: 'none' },
        },
        {
          name: 'wg1',
          zone: 'vpn',
          enabled: true,
          ipv4: { mode: 'static', address: '10.66.1.2/32' },
          ipv6: { mode: 'none' },
          wireguard: { privateKey: 'x', peers: [] },
        },
        {
          name: 'tun0',
          zone: 'vpn',
          enabled: true,
          ipv4: { mode: 'none' },
          ipv6: { mode: 'none' },
          openvpn: { remotes: [{ host: '198.51.100.7', port: 1194, proto: 'udp' }], caPem: 'x' },
        },
        {
          name: 'tailscale0',
          zone: 'tailnet',
          enabled: true,
          ipv4: { mode: 'none' },
          ipv6: { mode: 'none' },
          tailscale: { port: 41641 },
        },
      ],
      gateways: gateway ? [gateway] : [{ name: 'wan', enabled: true, interface: 'eth0' }],
      rules: [],
    }),
  )
  const wrapper = mount(GatewayDialog, {
    props: { open: true, gateway: gateway ? config.gateways[0] : null, status },
    global: { stubs },
  })
  return { wrapper, config }
}

describe('GatewayDialog', () => {
  beforeEach(() => setActivePinia(createPinia()))
  afterEach(() => vi.restoreAllMocks())

  it('asks a line for its priority', async () => {
    const { wrapper } = open()
    await flushPromises()
    expect(wrapper.find<HTMLSelectElement>('#gw-if').element.value).toBe('eth0')
    expect(wrapper.find('#gw-prio').exists()).toBe(true)
    expect(wrapper.find('#gw-monitor').attributes('required')).toBeUndefined()
  })

  // No address on a tunnel sends rule traffic into it: it never carries the
  // default route, so there is no priority to give, and nothing to ping but
  // a monitor beyond the tunnel.
  it('makes a tunnel with no address a tunnel gateway', async () => {
    const { wrapper, config } = open()
    await wrapper.find('#gw-if').setValue('wg1')
    expect(wrapper.find('#gw-prio').exists()).toBe(false)
    expect(wrapper.find('#gw-monitor').attributes('required')).toBeDefined()
    expect(wrapper.find('.description').text()).toBe(
      'With the tunnel down, its traffic is dropped.',
    )
    expect(wrapper.text()).toContain('Empty sends traffic from rules into the tunnel.')

    await wrapper.find('#gw-name').setValue('vpn')
    await wrapper.find('#gw-monitor').setValue('10.64.0.1')
    await wrapper.find('form').trigger('submit')
    expect(config.gateways.find((g) => g.name === 'vpn')).toEqual({
      name: 'vpn',
      enabled: true,
      interface: 'wg1',
      monitor: '10.64.0.1',
    })
  })

  it('treats a tunnel given an address as a line', async () => {
    const { wrapper } = open()
    await wrapper.find('#gw-if').setValue('wg1')
    await wrapper.find('#gw-addr').setValue('10.66.1.1')
    expect(wrapper.find('#gw-prio').exists()).toBe(true)
    expect(wrapper.find('#gw-monitor').attributes('required')).toBeUndefined()
  })

  // Empty is the next hop, said where the address would go; the one
  // address offered is the DNS upstream, in a family the gateway probes.
  it('says what an empty monitor probes, and offers the DNS upstream', async () => {
    const { wrapper } = open(null, {
      services: { dns: { enabled: true, upstreams: ['2001:db8::53', '192.0.2.53'] } },
    })
    await flushPromises()
    const monitor = wrapper.find<HTMLInputElement>('#gw-monitor')
    expect(monitor.attributes('placeholder')).toBe('the next hop')
    expect(wrapper.text()).toContain('Empty probes the next hop, which says the line is up.')
    const find = () => wrapper.findAll('button').find((b) => b.text().startsWith('Use '))
    const use = () => must(find())
    expect(use().text()).toBe('Use 2001:db8::53, the DNS upstream')
    await wrapper.find('#gw-addr').setValue('198.51.100.1')
    expect(use().text()).toBe('Use 192.0.2.53, the DNS upstream')
    await use().trigger('click')
    expect(monitor.element.value).toBe('192.0.2.53')
    expect(find()).toBeUndefined()
  })

  it('offers no upstream to a router that looks names up itself', async () => {
    const { wrapper } = open(null, {
      services: { dns: { enabled: true, resolver: 'recursive', upstreams: ['192.0.2.53'] } },
    })
    await flushPromises()
    expect(wrapper.findAll('button').some((b) => b.text().startsWith('Use '))).toBe(false)
  })

  it('offers the first DNS over TLS resolver, and an IPv4 one to a tunnel', async () => {
    const { wrapper } = open(null, {
      services: {
        dns: {
          enabled: true,
          resolver: 'tls',
          tlsUpstreams: [
            { address: '2001:db8::9', hostname: 'dns.example' },
            { address: '192.0.2.9', hostname: 'dns.example' },
          ],
        },
      },
    })
    await flushPromises()
    const use = () => must(wrapper.findAll('button').find((b) => b.text().startsWith('Use ')))
    expect(use().text()).toBe('Use 2001:db8::9, the DNS upstream')
    await wrapper.find('#gw-if').setValue('wg1')
    expect(use().text()).toBe('Use 192.0.2.9, the DNS upstream')
  })

  // Empty keeps the default, which the placeholder shows; 0 is off and is
  // kept as such.
  it('keeps the thresholds a gateway warns over, unset unless given', async () => {
    const { wrapper, config } = open({
      name: 'wan',
      enabled: true,
      interface: 'eth0',
      slowAboveMs: 0,
    })
    await flushPromises()
    expect(wrapper.find<HTMLInputElement>('#gw-slow').element.value).toBe('0')
    expect(wrapper.find('#gw-lossy').attributes('placeholder')).toBe('10')
    await wrapper.find('form').trigger('submit')
    expect(must(config.gateways[0]).slowAboveMs).toBe(0)
    expect('lossyAbovePercent' in must(config.gateways[0])).toBe(false)

    const again = open({ name: 'wan', enabled: true, interface: 'eth0' })
    await flushPromises()
    await again.wrapper.find('#gw-lossy').setValue('5')
    await again.wrapper.find('form').trigger('submit')
    expect(must(again.config.gateways[0]).lossyAbovePercent).toBe(5)
    expect('slowAboveMs' in must(again.config.gateways[0])).toBe(false)
  })

  it('probes every 30 seconds unless told, 5 at least', async () => {
    const { wrapper, config } = open({ name: 'wan', enabled: true, interface: 'eth0' })
    await flushPromises()
    const every = wrapper.find('#gw-every')
    expect(every.attributes('placeholder')).toBe('30')
    expect(every.attributes('min')).toBe('5')
    expect(every.attributes('max')).toBe('300')
    await wrapper.find('form').trigger('submit')
    expect('probeEverySeconds' in must(config.gateways[0])).toBe(false)
    await every.setValue('60')
    await wrapper.find('form').trigger('submit')
    expect(must(config.gateways[0]).probeEverySeconds).toBe(60)
  })

  it('takes how many probes decide a gateway, 3 down and 2 up unless told', async () => {
    const { wrapper, config } = open({ name: 'wan', enabled: true, interface: 'eth0' })
    await flushPromises()
    expect(wrapper.find('#gw-down').attributes('placeholder')).toBe('3')
    expect(wrapper.find('#gw-up').attributes('placeholder')).toBe('2')
    await wrapper.find('form').trigger('submit')
    expect('downAfterProbes' in must(config.gateways[0])).toBe(false)
    expect('upAfterProbes' in must(config.gateways[0])).toBe(false)
    await wrapper.find('#gw-down').setValue('5')
    await wrapper.find('#gw-up').setValue('1')
    await wrapper.find('form').trigger('submit')
    expect(must(config.gateways[0]).downAfterProbes).toBe(5)
    expect(must(config.gateways[0]).upAfterProbes).toBe(1)
  })
  it('treats an OpenVPN tunnel as a tunnel gateway even when switching from an addressed form', async () => {
    const { wrapper, config } = open()
    await wrapper.find('#gw-addr').setValue('192.0.2.1')
    await wrapper.find('#gw-if').setValue('tun0')
    expect(wrapper.find('#gw-addr').exists()).toBe(false)
    expect(wrapper.find('#gw-prio').exists()).toBe(false)
    expect(wrapper.text()).not.toContain('Find a nearby hop')
    expect(wrapper.find('#gw-monitor').attributes('required')).toBeDefined()

    await wrapper.find('#gw-name').setValue('ovpn')
    await wrapper.find('#gw-monitor').setValue('10.8.0.1')
    await wrapper.find('form').trigger('submit')
    expect(config.gateways.find((g) => g.name === 'ovpn')).toEqual({
      name: 'ovpn',
      enabled: true,
      interface: 'tun0',
      monitor: '10.8.0.1',
    })

    // Reopening and saving untouched leaves the OpenVPN gateway unchanged.
    const untouched = open({ name: 'ovpn', enabled: true, interface: 'tun0', monitor: '10.8.0.1' })
    await flushPromises()
    await untouched.wrapper.find('form').trigger('submit')
    expect(untouched.config.gateways).toEqual([
      { name: 'ovpn', enabled: true, interface: 'tun0', monitor: '10.8.0.1' },
    ])
  })

  it('hides bridge, bond, and PPPoE ports unless already selected on the edited gateway', async () => {
    const portDraft = configOf({
      version: 19,
      zones: [{ name: 'wan', external: true }],
      interfaces: [
        {
          name: 'eth1',
          zone: 'wan',
          enabled: true,
          ipv4: { mode: 'none' },
          ipv6: { mode: 'none' },
        },
        {
          name: 'br0',
          zone: 'wan',
          enabled: true,
          ipv4: { mode: 'dhcp' },
          ipv6: { mode: 'none' },
          bridge: { members: ['eth1'] },
        },
        { name: 'eth2', enabled: true, ipv4: { mode: 'none' }, ipv6: { mode: 'none' } },
        {
          name: 'bond0',
          zone: 'wan',
          enabled: true,
          ipv4: { mode: 'dhcp' },
          ipv6: { mode: 'none' },
          bond: { mode: '802.3ad', members: ['eth2'] },
        },
        { name: 'eth3', enabled: true, ipv4: { mode: 'none' }, ipv6: { mode: 'none' } },
        {
          name: 'ppp0',
          zone: 'wan',
          enabled: true,
          ipv4: { mode: 'ppp' },
          ipv6: { mode: 'none' },
          pppoe: { parent: 'eth3', username: 'u', password: 'p' },
        },
      ],
      gateways: [],
    })

    // Adding a gateway skips the port listed first and picks the first usable WAN.
    const config = useConfigStore()
    config.replaceDraft(portDraft)
    const adding = mount(GatewayDialog, {
      props: { open: true, gateway: null, status: null },
      global: { stubs },
    })
    await flushPromises()
    expect(adding.find<HTMLSelectElement>('#gw-if').element.value).toBe('br0')
    const values = adding.findAll('#gw-if option').map((o) => o.attributes('value'))
    expect(values).toEqual(expect.arrayContaining(['br0', 'bond0', 'ppp0']))
    expect(values).not.toContain('eth1')
    expect(values).not.toContain('eth2')
    expect(values).not.toContain('eth3')

    // Editing an existing gateway on a port keeps that port visible and saves untouched.
    const legacy = { name: 'old', enabled: true, interface: 'eth1', address: '198.51.100.1' }
    config.replaceDraft({ ...portDraft, gateways: [legacy] })
    const editing = mount(GatewayDialog, {
      props: { open: true, gateway: config.gateways[0], status: null },
      global: { stubs },
    })
    await flushPromises()
    expect(editing.findAll('#gw-if option').map((o) => o.attributes('value'))).toContain('eth1')
    expect(editing.text()).not.toContain('Find a nearby hop')
    await editing.find('form').trigger('submit')
    expect(config.gateways).toEqual([legacy])
  })

  it('swaps address for an exit node select when Tailscale is running with exit-node peers', async () => {
    const status: TailscaleStatus = {
      setUp: true,
      running: true,
      package: { state: 'installed', origin: 'tailscale', applied: true },
      viaTailnet: false,
      ips: ['100.64.0.2'],
      health: [],
      peers: [
        {
          hostName: 'ams-vps',
          dnsName: 'ams-1.tail1234.ts.net.',
          ips: ['100.64.0.9'],
          routes: [],
          online: true,
          active: false,
          exitNode: true,
        },
        {
          hostName: 'laptop',
          dnsName: 'laptop.tail1234.ts.net.',
          ips: ['100.64.0.10'],
          routes: [],
          online: true,
          active: false,
          exitNode: false,
        },
      ],
    }
    vi.spyOn(api.tailscale, 'status').mockResolvedValue(status)

    const { wrapper, config } = open()
    await wrapper.find('#gw-if').setValue('tailscale0')
    await flushPromises()

    expect(wrapper.find('#gw-addr').exists()).toBe(false)
    expect(wrapper.find('#gw-prio').exists()).toBe(false)
    expect(wrapper.find('#gw-monitor').attributes('required')).toBeUndefined()
    expect(wrapper.find('#gw-monitor').attributes('placeholder')).toBe('the exit node')
    expect(wrapper.text()).toContain('One per router.')
    expect(wrapper.text()).toContain('Empty pings the exit node.')

    const exitSelect = wrapper.find('select#gw-exit-node')
    expect(exitSelect.exists()).toBe(true)
    const values = exitSelect.findAll('option').map((o) => o.attributes('value'))
    expect(values).toEqual(['', 'ams-1'])

    await wrapper.find('#gw-name').setValue('amsterdam')
    await exitSelect.setValue('ams-1')
    await wrapper.find('form').trigger('submit')
    expect(config.gateways.find((g) => g.name === 'amsterdam')).toEqual({
      name: 'amsterdam',
      enabled: true,
      interface: 'tailscale0',
      exitNode: 'ams-1',
    })
  })

  it('falls back to a text input for exit node when Tailscale is not running', async () => {
    vi.spyOn(api.tailscale, 'status').mockResolvedValue({
      setUp: false,
      running: false,
      package: { state: 'absent', origin: 'tailscale', applied: false },
      viaTailnet: false,
      ips: [],
      health: [],
      peers: [],
    })
    const { wrapper, config } = open()
    await wrapper.find('#gw-if').setValue('tailscale0')
    await flushPromises()

    const exitInput = wrapper.find('input#gw-exit-node')
    expect(exitInput.exists()).toBe(true)
    await wrapper.find('#gw-name').setValue('amsterdam')
    await exitInput.setValue('100.64.0.9')
    await wrapper.find('form').trigger('submit')
    expect(config.gateways.find((g) => g.name === 'amsterdam')).toEqual({
      name: 'amsterdam',
      enabled: true,
      interface: 'tailscale0',
      exitNode: '100.64.0.9',
    })
  })

  it('finds a nearby hop for the never-answered family on a dual-stack gateway', async () => {
    const spy = vi.spyOn(api.gatewayHistory, 'suggestMonitor').mockResolvedValue({
      interface: 'eth0',
      family: 'IPv6',
      target: '2620:fe::fe',
      suggested: { address: '2001:db8:2::2', ttl: 2, rttMs: 0.7 },
      hops: [{ ttl: 2, address: '2001:db8:2::2', traceRttMs: 0.8, echoOk: true, rttMs: 0.7 }],
      note: 'Provider router at hop 2; it may rate-limit ping or change over time.',
    })
    const status: GatewayStatus = {
      name: 'wan',
      interface: 'eth0',
      priority: 0,
      metric: 100,
      online: true,
      unknown: false,
      active: true,
      latencyMs: 1.2,
      lossPercent: 0,
      span: 300,
      families: [
        {
          family: 'IPv4',
          address: '192.0.2.1',
          online: true,
          unknown: false,
          latencyMs: 1.2,
          lossPercent: 0,
        },
        {
          family: 'IPv6',
          address: 'fe80::1',
          online: false,
          unknown: false,
          neverAnswered: true,
          latencyMs: 0,
          lossPercent: 100,
        },
      ],
    }

    const { wrapper } = open({ name: 'wan', enabled: true, interface: 'eth0' }, {}, status)
    await flushPromises()
    const findBtn = must(
      wrapper.findAll('button').find((b) => b.text().includes('Find a nearby hop')),
    )
    await findBtn.trigger('click')
    await flushPromises()

    expect(spy).toHaveBeenCalledWith({ interface: 'eth0', address: undefined, family: 'IPv6' })
    expect(wrapper.text()).toContain('Hop 2: 2001:db8:2::2 (0.7 ms).')
    expect(wrapper.text()).toContain('A monitor address probes only its own address family.')
    expect(wrapper.find<HTMLInputElement>('#gw-monitor').element.value).toBe('')

    const useBtn = must(wrapper.findAll('button').find((b) => b.text() === 'Use 2001:db8:2::2'))
    await useBtn.trigger('click')
    expect(wrapper.find<HTMLInputElement>('#gw-monitor').element.value).toBe('2001:db8:2::2')
  })

  it('shows the note when no nearby hop answers ping', async () => {
    vi.spyOn(api.gatewayHistory, 'suggestMonitor').mockResolvedValue({
      interface: 'eth0',
      family: 'IPv4',
      target: '192.0.2.1',
      hops: [],
      note: 'No hop replied within 4 hops; the provider may filter probes to 192.0.2.1.',
    })
    const { wrapper } = open({ name: 'wan', enabled: true, interface: 'eth0' })
    await flushPromises()
    const findBtn = must(
      wrapper.findAll('button').find((b) => b.text().includes('Find a nearby hop')),
    )
    await findBtn.trigger('click')
    await flushPromises()

    expect(wrapper.text()).toContain('No hop replied within 4 hops')
    expect(wrapper.findAll('button').some((b) => b.text().startsWith('Use '))).toBe(false)
  })

  it('hides Find a nearby hop for tunnel, Tailscale, and viewer roles', async () => {
    vi.spyOn(api.tailscale, 'status').mockResolvedValue({
      setUp: false,
      running: false,
      package: { state: 'absent', origin: 'tailscale', applied: false },
      viaTailnet: false,
      ips: [],
      health: [],
      peers: [],
    })
    const { wrapper } = open()
    await wrapper.find('#gw-if').setValue('wg1')
    expect(wrapper.text()).not.toContain('Find a nearby hop')

    await wrapper.find('#gw-if').setValue('tailscale0')
    await flushPromises()
    expect(wrapper.text()).not.toContain('Find a nearby hop')

    const auth = useAuthStore()
    auth.user = {
      username: 'look',
      role: 'viewer',
      created: '',
      lastSeen: '',
      expires: '',
      mfa: false,
      address: '127.0.0.1',
    }
    await wrapper.find('#gw-if').setValue('eth0')
    expect(wrapper.text()).not.toContain('Find a nearby hop')
  })
})

describe('GatewayDialog round trip', () => {
  beforeEach(() => setActivePinia(createPinia()))
  afterEach(() => vi.restoreAllMocks())

  it('reopens the first line as saved and leaves an untouched save alone', async () => {
    const { wrapper, config } = open({ name: 'wan', enabled: true, interface: 'eth0' })
    config.saved = JSON.parse(JSON.stringify(config.draft)) as typeof config.draft
    await flushPromises()
    await wrapper.get('form').trigger('submit')
    expect(config.dirty).toBe(false)
  })

  it('leaves an untouched save alone after finding a nearby hop without clicking Use', async () => {
    vi.spyOn(api.gatewayHistory, 'suggestMonitor').mockResolvedValue({
      interface: 'eth0',
      family: 'IPv4',
      target: '9.9.9.9',
      suggested: { address: '192.168.10.1', ttl: 2, rttMs: 0.4 },
      hops: [{ ttl: 2, address: '192.168.10.1', traceRttMs: 0.5, echoOk: true, rttMs: 0.4 }],
      note: 'Provider router at hop 2; it may rate-limit ping or change over time.',
    })
    const { wrapper, config } = open({ name: 'wan', enabled: true, interface: 'eth0' })
    config.saved = JSON.parse(JSON.stringify(config.draft)) as typeof config.draft
    await flushPromises()

    const findBtn = must(
      wrapper.findAll('button').find((b) => b.text().includes('Find a nearby hop')),
    )
    await findBtn.trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('Hop 2: 192.168.10.1 (0.4 ms).')

    await wrapper.get('form').trigger('submit')
    expect(config.dirty).toBe(false)
    expect(must(config.gateways[0]).monitor).toBeUndefined()
  })

  it('reopens an exit-node gateway and leaves an untouched save alone', async () => {
    vi.spyOn(api.tailscale, 'status').mockResolvedValue({
      setUp: true,
      running: true,
      package: { state: 'installed', origin: 'tailscale', applied: true },
      viaTailnet: false,
      ips: ['100.64.0.2'],
      health: [],
      peers: [
        {
          hostName: 'tok-vps',
          dnsName: 'tok-1.tail1234.ts.net.',
          ips: ['100.64.0.12'],
          routes: [],
          online: true,
          active: false,
          exitNode: true,
        },
      ],
    })
    const { wrapper, config } = open({
      name: 'amsterdam',
      enabled: true,
      interface: 'tailscale0',
      exitNode: 'ams-1',
    })
    config.saved = JSON.parse(JSON.stringify(config.draft)) as typeof config.draft
    await flushPromises()
    await wrapper.get('form').trigger('submit')
    expect(config.dirty).toBe(false)
  })
})
