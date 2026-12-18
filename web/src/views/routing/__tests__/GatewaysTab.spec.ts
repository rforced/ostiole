import { mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it } from 'vitest'

import { useAsync } from '@/lib/async'
import type { DetectedGatewayReply } from '@/lib/types.gen'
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
})
