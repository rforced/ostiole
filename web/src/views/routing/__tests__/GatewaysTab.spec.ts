import { mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it } from 'vitest'

import { useAsync } from '@/lib/async'
import type { DetectedGatewayReply } from '@/lib/types.gen'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { configOf, fixture } from '@/test/fixtures'
import GatewaysTab from '@/views/routing/GatewaysTab.vue'

const stubs = {
  ClearLogButton: true,
  ConfirmButton: true,
  GatewayDialog: true,
  GatewayGroupDialog: true,
  GatewayHistoryDialog: true,
  RouterLink: true,
}

describe('GatewaysTab', () => {
  beforeEach(() => setActivePinia(createPinia()))

  it('marks a gateway on a disabled interface as off and leaves failover off', () => {
    const config = useConfigStore()
    config.replaceDraft(
      configOf({
        version: 19,
        zones: [{ name: 'wan', external: true }],
        interfaces: [
          {
            name: 'eth0',
            zone: 'wan',
            enabled: true,
            ipv4: { mode: 'dhcp' },
            ipv6: { mode: 'none' },
          },
          {
            name: 'eth1',
            zone: 'wan',
            enabled: false,
            ipv4: { mode: 'dhcp' },
            ipv6: { mode: 'none' },
          },
        ],
        gateways: [
          { name: 'gw_eth0', enabled: true, interface: 'eth0' },
          { name: 'gw_eth1', enabled: true, interface: 'eth1' },
        ],
      }),
    )

    const detected = [
      fixture<DetectedGatewayReply>({
        interface: 'eth1',
        address: '198.51.100.1',
        family: 'IPv4',
        metric: 20,
        protocol: 'dhcp',
        configured: 'gw_eth1',
        suggested: { name: 'gw_eth12', enabled: true, interface: 'eth1' },
      }),
    ]

    const wrapper = mount(GatewaysTab, {
      props: {
        live: [],
        policy: [],
        detected,
        refresh: useAsync(async () => {}),
      },
      global: { stubs },
    })

    expect(wrapper.text()).not.toContain('default route moves off')
    const rows = wrapper.findAll('table')[0]?.findAll('tbody tr') ?? []
    expect(rows).toHaveLength(2)
    expect(rows[0]?.classes()).not.toContain('opacity-50')
    expect(rows[0]?.text()).not.toContain('interface off')
    expect(rows[1]?.classes()).toContain('opacity-50')
    expect(rows[1]?.text()).toContain('interface off')
    expect(rows[1]?.text()).not.toContain('kernel:')

    const detectedRow = wrapper.findAll('table')[1]?.find('tbody tr')
    expect(detectedRow?.text()).toContain('not watched')
    expect(detectedRow?.text()).toContain('eth1 is off')
    expect(detectedRow?.find('button').exists()).toBe(false)
  })

  it('drops stale claims on draft-enslaved ports and renders OpenVPN as a tunnel', () => {
    const config = useConfigStore()
    config.replaceDraft(
      configOf({
        version: 19,
        zones: [{ name: 'wan', external: true }],
        interfaces: [
          {
            name: 'br0',
            zone: 'wan',
            enabled: true,
            ipv4: { mode: 'dhcp' },
            ipv6: { mode: 'none' },
            bridge: { members: ['eth3'] },
          },
          {
            name: 'eth3',
            enabled: true,
            ipv4: { mode: 'none' },
            ipv6: { mode: 'none' },
          },
          {
            name: 'ovpn0',
            zone: 'wan',
            enabled: true,
            ipv4: { mode: 'none' },
            ipv6: { mode: 'none' },
            openvpn: { remotes: [{ host: 'vpn.example', port: 1194, proto: 'udp' }], caPem: 'x' },
          },
        ],
        gateways: [
          { name: 'gw_eth3', enabled: true, interface: 'eth3', address: '198.51.100.1' },
          {
            name: 'ovpn',
            enabled: true,
            interface: 'ovpn0',
            address: '10.8.0.1',
            monitor: '10.8.0.1',
          },
        ],
      }),
    )

    const detected = [
      fixture<DetectedGatewayReply>({
        interface: 'eth3',
        address: '198.51.100.1',
        family: 'IPv4',
        metric: 20,
        protocol: 'static',
        configured: 'gw_eth3',
        suggested: { name: 'gw_eth32', enabled: true, interface: 'eth3', address: '198.51.100.1' },
      }),
    ]

    const wrapper = mount(GatewaysTab, {
      props: {
        live: [],
        policy: [],
        detected,
        refresh: useAsync(async () => {}),
      },
      global: { stubs },
    })

    const gwRows = wrapper.findAll('table')[0]?.findAll('tbody tr') ?? []
    expect(gwRows[0]?.text()).not.toContain('kernel:')
    expect(gwRows[1]?.text()).toContain('through the tunnel')

    const detectedRow = wrapper.findAll('table')[1]?.find('tbody tr')
    expect(detectedRow?.text()).toContain('not watched')
    expect(detectedRow?.text()).toContain('eth3 is part of br0')
    expect(detectedRow?.find('button').exists()).toBe(false)
  })

  it('adopts two static routes on one interface as distinct gateways without overwriting', async () => {
    const config = useConfigStore()
    config.replaceDraft(
      configOf({
        version: 19,
        zones: [{ name: 'wan', external: true }],
        interfaces: [
          {
            name: 'eth0',
            zone: 'wan',
            enabled: true,
            ipv4: { mode: 'static', address: '192.0.2.2/24' },
            ipv6: { mode: 'static', address: '2001:db8::2/64' },
          },
        ],
        gateways: [],
        gatewayGroups: [{ name: 'gw_eth02', enabled: true, members: [] }],
      }),
    )

    // Deliberately pass identical server-side suggested names as the bug did.
    const detected = [
      fixture<DetectedGatewayReply>({
        interface: 'eth0',
        address: '192.0.2.1',
        family: 'IPv4',
        metric: 10,
        protocol: 'static',
        suggested: { name: 'gw_eth0', enabled: true, interface: 'eth0', address: '192.0.2.1' },
      }),
      fixture<DetectedGatewayReply>({
        interface: 'eth0',
        address: '2001:db8::1',
        family: 'IPv6',
        metric: 10,
        protocol: 'static',
        suggested: { name: 'gw_eth0', enabled: true, interface: 'eth0', address: '2001:db8::1' },
      }),
    ]

    const wrapper = mount(GatewaysTab, {
      props: {
        live: [],
        policy: [],
        detected,
        refresh: useAsync(async () => {}),
      },
      global: { stubs },
    })

    const detectedRows = () => wrapper.findAll('table')[1]?.findAll('tbody tr') ?? []
    expect(detectedRows()[0]?.find('button').text()).toBe('Add as gw_eth0')
    await detectedRows()[0]?.find('button').trigger('click')

    // Second row updates immediately against the draft and skips gateway group gw_eth02.
    expect(detectedRows()[0]?.text()).toContain('gw_eth0')
    expect(detectedRows()[0]?.find('button').exists()).toBe(false)
    expect(detectedRows()[1]?.find('button').text()).toBe('Add as gw_eth03')
    await detectedRows()[1]?.find('button').trigger('click')

    expect(config.gateways).toEqual([
      { name: 'gw_eth0', enabled: true, interface: 'eth0', address: '192.0.2.1' },
      { name: 'gw_eth03', enabled: true, interface: 'eth0', address: '2001:db8::1', priority: 1 },
    ])
    expect(detectedRows()[0]?.text()).toContain('gw_eth0')
    expect(detectedRows()[1]?.text()).toContain('gw_eth03')
    expect(detectedRows()[1]?.find('button').exists()).toBe(false)
  })

  it('covers a dynamic dual-stack pair with one adopted gateway and works after draft mode edits', async () => {
    const config = useConfigStore()
    config.replaceDraft(
      configOf({
        version: 19,
        zones: [{ name: 'wan', external: true }],
        interfaces: [
          {
            name: 'eth0',
            zone: 'wan',
            enabled: true,
            ipv4: { mode: 'dhcp' },
            ipv6: { mode: 'slaac' },
          },
        ],
        gateways: [],
      }),
    )

    // No server suggested payload (as when eth0 was switched static -> dhcp in draft).
    const detected = [
      fixture<DetectedGatewayReply>({
        interface: 'eth0',
        address: '198.51.100.1',
        family: 'IPv4',
        metric: 10,
        protocol: 'dhcp',
      }),
      fixture<DetectedGatewayReply>({
        interface: 'eth0',
        address: 'fe80::1',
        family: 'IPv6',
        metric: 10,
        protocol: 'ra',
      }),
    ]

    const wrapper = mount(GatewaysTab, {
      props: {
        live: [],
        policy: [],
        detected,
        refresh: useAsync(async () => {}),
      },
      global: { stubs },
    })

    const detectedRows = () => wrapper.findAll('table')[1]?.findAll('tbody tr') ?? []
    expect(detectedRows()[0]?.find('button').text()).toBe('Add as gw_eth0')
    await detectedRows()[0]?.find('button').trigger('click')

    expect(config.gateways).toEqual([{ name: 'gw_eth0', enabled: true, interface: 'eth0' }])
    expect(detectedRows()[0]?.find('button').exists()).toBe(false)
    expect(detectedRows()[1]?.find('button').exists()).toBe(false)
    expect(detectedRows()[1]?.text()).toContain('gw_eth0')
  })

  it('hides adopt buttons for read-only viewers and skips a disabled gateway name on the same link', async () => {
    const auth = useAuthStore()
    auth.user = fixture<NonNullable<typeof auth.user>>({ username: 'viewer', role: 'viewer' })
    const config = useConfigStore()
    config.replaceDraft(
      configOf({
        version: 19,
        zones: [{ name: 'wan', external: true }],
        interfaces: [
          {
            name: 'eth0',
            zone: 'wan',
            enabled: true,
            ipv4: { mode: 'static', address: '192.0.2.2/24' },
            ipv6: { mode: 'static', address: '2001:db8::2/64' },
          },
        ],
        gateways: [{ name: 'gw_eth0', enabled: false, interface: 'eth0', address: '192.0.2.1' }],
      }),
    )

    const detected = [
      fixture<DetectedGatewayReply>({
        interface: 'eth0',
        address: '192.0.2.1',
        family: 'IPv4',
        metric: 10,
        protocol: 'static',
      }),
      fixture<DetectedGatewayReply>({
        interface: 'eth0',
        address: '2001:db8::1',
        family: 'IPv6',
        metric: 10,
        protocol: 'static',
      }),
    ]

    const wrapper = mount(GatewaysTab, {
      props: { live: [], policy: [], detected, refresh: useAsync(async () => {}) },
      global: { stubs },
    })
    const detectedRows = () => wrapper.findAll('table')[1]?.findAll('tbody tr') ?? []
    expect(detectedRows()[0]?.find('button').exists()).toBe(false)
    expect(detectedRows()[1]?.find('button').exists()).toBe(false)

    // Switch to admin: first row stays disabled (no adopt), second adopts as gw_eth02.
    auth.user = fixture<NonNullable<typeof auth.user>>({ username: 'admin', role: 'admin' })
    await wrapper.vm.$nextTick()
    expect(detectedRows()[0]?.find('button').exists()).toBe(false)
    expect(detectedRows()[1]?.find('button').text()).toBe('Add as gw_eth02')
    await detectedRows()[1]?.find('button').trigger('click')
    expect(config.gateways).toEqual([
      { name: 'gw_eth0', enabled: false, interface: 'eth0', address: '192.0.2.1' },
      { name: 'gw_eth02', enabled: true, interface: 'eth0', address: '2001:db8::1', priority: 1 },
    ])
  })

  it('displays and adopts a device-only PPPoE route without pinning an address', async () => {
    const config = useConfigStore()
    config.replaceDraft(
      configOf({
        version: 19,
        zones: [{ name: 'wan', external: true }],
        interfaces: [
          {
            name: 'ppp0',
            zone: 'wan',
            enabled: true,
            ipv4: { mode: 'ppp' },
            ipv6: { mode: 'ppp' },
            pppoe: { parent: 'eth0', username: 'u', password: 'p', ipv6: true },
          },
        ],
        gateways: [],
      }),
    )

    const detected = [
      fixture<DetectedGatewayReply>({
        interface: 'ppp0',
        address: '',
        family: 'IPv4',
        metric: 10,
        protocol: 'boot',
      }),
      fixture<DetectedGatewayReply>({
        interface: 'ppp0',
        address: 'fe80::1',
        family: 'IPv6',
        metric: 10,
        protocol: 'ra',
      }),
    ]

    const wrapper = mount(GatewaysTab, {
      props: { live: [], policy: [], detected, refresh: useAsync(async () => {}) },
      global: { stubs },
    })

    const detectedRows = () => wrapper.findAll('table')[1]?.findAll('tbody tr') ?? []
    expect(detectedRows()[0]?.text()).toContain('dev ppp0')
    expect(detectedRows()[0]?.find('button').text()).toBe('Add as gw_ppp0')

    await detectedRows()[0]?.find('button').trigger('click')
    expect(config.gateways).toEqual([{ name: 'gw_ppp0', enabled: true, interface: 'ppp0' }])
    expect(detectedRows()[0]?.find('button').exists()).toBe(false)
    expect(detectedRows()[1]?.find('button').exists()).toBe(false)
    const gwRow = wrapper.findAll('table')[0]?.find('tbody tr')?.text()
    expect(gwRow).toContain('from PPP')
    expect(gwRow).toContain('kernel: dev ppp0 · metric 10 · boot')
  })
})
