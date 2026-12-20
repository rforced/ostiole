import { mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it } from 'vitest'

import type { Interface, OpenvpnTunnel } from '@/lib/types.gen'
import { useConfigStore } from '@/stores/config'
import { configOf, fixture } from '@/test/fixtures'
import TunnelsTab from '@/views/vpn/openvpn/TunnelsTab.vue'

const stubs = {
  OvpnTunnelDialog: true,
  OvpnFileDialog: true,
  RouterLink: { template: '<a><slot /></a>' },
}

describe('OpenVPN TunnelsTab', () => {
  beforeEach(() => setActivePinia(createPinia()))

  it('shows running tunnel traffic with down/up arrows and a dash when stopped', () => {
    const config = useConfigStore()
    config.replaceDraft(
      configOf({
        zones: [{ name: 'vpn' }],
        interfaces: [
          fixture<Interface>({
            name: 'ovpn0',
            zone: 'vpn',
            enabled: true,
            openvpn: { remotes: [{ host: 'vpn.example', port: 1194, proto: 'udp' }], caPem: 'x' },
          }),
          fixture<Interface>({
            name: 'ovpn1',
            zone: 'vpn',
            enabled: true,
            openvpn: {
              remotes: [{ host: 'backup.example', port: 1194, proto: 'udp' }],
              caPem: 'x',
            },
          }),
        ],
      }),
    )
    const live = new Map<string, OpenvpnTunnel>([
      [
        'ovpn0',
        fixture<OpenvpnTunnel>({
          name: 'ovpn0',
          running: true,
          connected: true,
          bytesIn: 9_000_000,
          bytesOut: 1_500,
        }),
      ],
      ['ovpn1', fixture<OpenvpnTunnel>({ name: 'ovpn1', running: false })],
    ])
    const wrapper = mount(TunnelsTab, {
      props: { live, gateways: [], read: { error: { value: '' } } },
      global: { stubs },
    })
    const cells = wrapper.findAll('tbody td[data-label="Traffic"]')
    expect(cells[0]?.findAll('div').map((d) => d.text())).toEqual(['↓ 9.0 MB', '↑ 1.5 kB'])
    expect(cells[1]?.text()).toBe('—')
  })
})
