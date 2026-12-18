import { RouterLinkStub, mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'

import type { Detected } from '@/lib/types.gen'
import { fixture } from '@/test/fixtures'
import GatewaysCard from '@/views/dashboard/GatewaysCard.vue'

describe('GatewaysCard', () => {
  it('shows family and protocol for unwatched device-only routes without duplicate keys', () => {
    const unwatched: Detected[] = [
      fixture<Detected>({
        interface: 'ppp0',
        address: '',
        family: 'IPv4',
        metric: 10,
        protocol: 'boot',
      }),
      fixture<Detected>({
        interface: 'ppp0',
        address: '',
        family: 'IPv6',
        metric: 10,
        protocol: 'boot',
      }),
      fixture<Detected>({
        interface: 'ppp0',
        address: '',
        family: 'IPv4',
        metric: 1_000_010,
        protocol: 'boot',
        demoted: true,
      }),
      fixture<Detected>({
        interface: 'eth0',
        address: '198.51.100.1',
        family: 'IPv4',
        metric: 20,
        protocol: 'dhcp',
      }),
    ]

    const w = mount(GatewaysCard, {
      props: { gateways: [], unwatched, loaded: true },
      global: { stubs: { RouterLink: RouterLinkStub } },
    })

    const rows = w.findAll('tr[data-unwatched]')
    expect(rows).toHaveLength(4)
    expect(rows[0]?.text()).toContain('ppp0')
    expect(rows[0]?.text()).toContain('IPv4 · boot')
    expect(rows[1]?.text()).toContain('IPv6 · boot')
    expect(rows[2]?.text()).toContain('IPv4 · boot')
    expect(rows[3]?.text()).toContain('198.51.100.1 · dhcp')
  })
})
