import { describe, expect, it } from 'vitest'

import { interfaceShape, linkShape, seedCandidates } from '@/lib/seedLinks'
import type { LiveLink } from '@/lib/types.gen'
import { fixture, must } from '@/test/fixtures'

const link = (name: string, kind: string, over: Partial<LiveLink> = {}) =>
  fixture<LiveLink>({ name, kind, carrier: true, addresses: [], ...over })

describe('seedCandidates', () => {
  it('offers what the router seed takes and hides what a runtime owns', () => {
    const links = [
      link('lo', 'loopback'),
      link('tunl0', 'ipip'),
      link('team0', 'team'),
      link('team0.5', 'vlan', { parent: 'team0', vlanId: 5 }),
      link('eth0', 'ethernet'),
      link('eth0.10', 'vlan', { parent: 'eth0', vlanId: 10 }),
      link('br0', 'bridge'),
      link('eth1', 'ethernet', { master: 'br0' }),
      link('vnet0', 'tun', { master: 'br0' }),
      link('bond0', 'bond', { bondMode: '802.3ad' }),
      link('eth2', 'ethernet', { master: 'bond0' }),
      link('bond0.20', 'vlan', { parent: 'bond0', vlanId: 20 }),
      link('docker0', 'bridge'),
      link('veth1', 'veth', { master: 'docker0' }),
      link('docker0.5', 'vlan', { parent: 'docker0', vlanId: 5 }),
      link('wl0', 'bridge'),
      link('ap0', 'ethernet', { master: 'wl0', wireless: true }),
      link('bond9', 'bond'),
      link('bond9.5', 'vlan', { parent: 'bond9', vlanId: 5 }),
      link('ovpn0', 'ovpn'),
      link('ovpn0.5', 'vlan', { parent: 'ovpn0', vlanId: 5 }),
      link('tailscale0', 'tun'),
      link('far0.5', 'vlan', { parent: 'gone0', vlanId: 5 }),
      link('eth1.7', 'vlan', { parent: 'eth1', vlanId: 7 }),
      link('ap0.7', 'vlan', { parent: 'ap0', vlanId: 7 }),
      link('ov0', 'bridge'),
      link('vxlan0', 'vxlan', { master: 'ov0' }),
      link('flannel.1', 'vxlan'),
      link('veth9', 'veth'),
    ]
    expect(seedCandidates(links).map((l) => l.name)).toEqual([
      'eth0',
      'eth0.10',
      'br0',
      'bond0',
      'bond0.20',
      'veth9',
    ])
  })

  it('ends on VLANs whose parents loop', () => {
    const links = [
      link('a0', 'vlan', { parent: 'b0', vlanId: 1 }),
      link('b0', 'vlan', { parent: 'a0', vlanId: 2 }),
    ]
    expect(seedCandidates(links)).toEqual([])
  })
})

describe('shapes', () => {
  const links = [
    link('br0', 'bridge'),
    link('eth1', 'ethernet', { master: 'br0' }),
    link('eth2', 'ethernet', { master: 'br0' }),
    link('bond0', 'bond'),
    link('eth3', 'ethernet', { master: 'bond0' }),
    link('eth0.10', 'vlan', { parent: 'eth0', vlanId: 10 }),
  ]

  it('says what a live link is made of', () => {
    expect(linkShape(must(links[0]), links)).toBe('bridge of eth1, eth2')
    expect(linkShape(must(links[3]), links)).toBe('bond of eth3')
    expect(linkShape({ ...must(links[3]), bondMode: '802.3ad' }, links)).toBe(
      '802.3ad bond of eth3',
    )
    expect(linkShape(must(links[5]), links)).toBe('VLAN 10 on eth0')
    expect(linkShape(must(links[1]), links)).toBe('')
  })

  it('says what a configured interface is made of', () => {
    const none = { enabled: true, ipv4: { mode: 'none' }, ipv6: { mode: 'none' } } as const
    expect(interfaceShape({ name: 'eth0.10', ...none, vlan: { parent: 'eth0', id: 10 } })).toBe(
      'VLAN 10 on eth0',
    )
    expect(
      interfaceShape({
        name: 'bond0',
        ...none,
        bond: { members: ['eth2', 'eth3'], mode: 'balance-rr' },
      }),
    ).toBe('balance-rr bond of eth2, eth3')
    expect(interfaceShape({ name: 'eth0', ...none })).toBe('')
  })
})
