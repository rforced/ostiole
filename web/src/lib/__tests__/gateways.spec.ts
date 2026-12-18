import { describe, expect, it } from 'vitest'

import {
  addProbe,
  canFailover,
  eventFor as eventForOf,
  eventText as eventTextOf,
  eventValues,
  gatewayClaimsRoute,
  gatewayDefaultRouteFamilies,
  gatewayNameFor,
  type GatewayEvent,
  historyRows,
  historySeries,
  measured,
  neverHint,
  probeFigures,
  stateOf,
  suggestGateway,
  unfollowableReason,
} from '@/lib/gateways'
import type { AddrMode, Bond, Config, Gateway, Interface, PPPoE } from '@/lib/types.gen'
import { fixture, type DeepPartial } from '@/test/fixtures'

const report = {
  families: [
    {
      family: 'IPv6',
      points: [
        [60, 7, 6, 8, 0],
        [180, null, null, null, 100],
      ],
    },
    {
      family: 'IPv4',
      points: [
        [60, 3, 2, 4, 0],
        [120, 5, 4, 6, 10],
      ],
    },
  ],
}

const eventText = (e: DeepPartial<GatewayEvent>) => eventTextOf(fixture<GatewayEvent>(e))
const eventFor = (e: DeepPartial<GatewayEvent>) => eventForOf(fixture<GatewayEvent>(e))

describe('gateways', () => {
  it('lays both families out by time, IPv4 first, a missing one undefined', () => {
    const { families, rows } = historyRows(report)
    expect(families).toEqual(['IPv4', 'IPv6'])
    expect(rows).toEqual([
      [60, 3, 2, 4, 7, 6, 8, 0, 0],
      [120, 5, 4, 6, undefined, undefined, undefined, 10, undefined],
      [180, undefined, undefined, undefined, null, null, null, undefined, 100],
    ])
    const { series, bars } = historySeries(families)
    expect(series.map((s) => [s.index, s.band])).toEqual([
      [1, [2, 3]],
      [4, [5, 6]],
    ])
    expect(bars.map((b) => [b.index, b.name])).toEqual([
      [7, 'IPv4 lost'],
      [8, 'IPv6 lost'],
    ])
  })

  it('draws lost probes apart from every line, and each family apart', () => {
    const { series, bars } = historySeries(['IPv4', 'IPv6'])
    const colors = [...series, ...bars].map((s) => s.color)
    expect(new Set(colors).size).toBe(colors.length)
  })

  it('adds a probe to its second, and lets go of what left the window', () => {
    let rows: Array<Array<number | null | undefined>> = [[800, 3, 3, 3, 0]]
    rows = addProbe(
      rows,
      ['IPv4'],
      { family: 'IPv4', time: new Date(1_200_000).toISOString(), latencyMs: 4 },
      '5m',
    )
    expect(rows).toEqual([[1200, 4, 4, 4, 0]])
    rows = addProbe(
      rows,
      ['IPv4'],
      { family: 'IPv4', time: new Date(1_205_000).toISOString(), lost: true },
      '5m',
    )
    expect(rows.at(-1)).toEqual([1205, null, null, null, 100])
    expect(
      addProbe(rows, ['IPv4'], { family: 'IPv6', time: new Date(1_210_000).toISOString() }, '5m'),
    ).toBe(rows)
  })

  it('works out five minutes of probes', () => {
    const rows = [
      [0, 2, 2, 2, 0],
      [5, 4, 4, 4, 0],
      [10, null, null, null, 100],
      [15, 6, 6, 6, 0],
    ]
    expect(probeFigures(rows, 0, 1)).toEqual({ sent: 4, mean: 4, worst: 6, loss: 25 })
  })

  it('says what was measured and how a gateway stands', () => {
    expect(measured('')).toBe('to the next hop')
    expect(measured('', 2)).toBe('to both next hops')
    expect(measured('192.0.2.53', 2)).toBe('to 192.0.2.53')
    expect(stateOf({ unknown: true })).toBe('probing')
    expect(stateOf({ online: true })).toBe('up')
    expect(stateOf({ neverAnswered: true })).toBe('never answered')
    expect(stateOf({})).toBe('down')
    expect(neverHint({})).toBe('Next hop does not answer ping. Set a monitor address to track it.')
    expect(neverHint({}, { lastError: 'timeout' })).toBe(
      'Next hop does not answer ping. Set a monitor address to track it.',
    )
    expect(neverHint({}, { lastError: 'no gateway address yet' })).toBe(
      'No next hop yet. Check the line or its lease.',
    )
    expect(neverHint({}, { lastError: 'gateway address lost' })).toBe(
      'No next hop yet. Check the line or its lease.',
    )
    expect(neverHint({ monitor: '192.0.2.53' })).toBe(
      'Check the monitor address, or remove the gateway.',
    )
  })

  it('says what each event was', () => {
    expect(eventText({ kind: 'up' })).toBe('Up again')
    expect(eventText({ kind: 'family-down', family: 'IPv6' })).toBe('IPv6 stopped answering')
    expect(eventText({ kind: 'monitor', monitor: '192.0.2.53' })).toBe(
      'Monitor changed to 192.0.2.53, was the next hop',
    )
    expect(eventText({ kind: 'lossy-end', family: 'IPv6' })).toBe('IPv6 no longer losing packets')
    expect(eventFor({ for: 240 })).toBe('4m')
    expect(eventFor({})).toBe('')
  })

  // The default route is set aside or put back, which is not the same as traffic moving.
  it('says a default route was set aside or put back, and searches by the same words', () => {
    expect(eventText({ kind: 'demoted', gateway: 'wan' })).toBe('Default route set aside')
    expect(eventText({ kind: 'restored', gateway: 'wan' })).toBe('Default route put back')
    expect(eventText({ kind: 'demoted', gateway: 'wan', family: 'IPv6' })).toBe(
      'IPv6 default route set aside',
    )
    expect(eventText({ kind: 'restored', gateway: 'wan', family: 'IPv4' })).toBe(
      'IPv4 default route put back',
    )
    expect(eventValues(fixture<GatewayEvent>({ kind: 'demoted', gateway: 'wan' }))).toContain(
      'default route set aside',
    )
    expect(eventValues(fixture<GatewayEvent>({ kind: 'restored', gateway: 'wan' }))).toContain(
      'default route put back',
    )
  })

  it('says how long slow and lossy were judged over, and nothing for an event without it', () => {
    const slow = { kind: 'slow', family: 'IPv4', latencyMs: 312.4, limit: 200 }
    const lossy = { kind: 'lossy', family: 'IPv6', lossPercent: 16.667, limit: 10 }
    expect(eventText({ ...slow, span: 300 })).toBe(
      'IPv4 slow, 312 ms on average over 5m, above 200 ms',
    )
    expect(eventText({ ...lossy, span: 60 })).toBe(
      'IPv6 losing packets, 17% lost over 1m, above 10%',
    )
    expect(eventText({ ...lossy, span: 3000 })).toBe(
      'IPv6 losing packets, 17% lost over 50m, above 10%',
    )
    expect(eventText(slow)).toBe('IPv4 slow, 312 ms on average, above 200 ms')
    expect(eventText(lossy)).toBe('IPv6 losing packets, 17% lost, above 10%')
  })
})

describe('failover by family', () => {
  const link = (name: string, v4: AddrMode, v6: AddrMode, over: Partial<Interface> = {}) =>
    fixture<Interface>({ name, enabled: true, ipv4: { mode: v4 }, ipv6: { mode: v6 }, ...over })
  const gw = (name: string, iface: string, address = '', enabled = true) =>
    fixture<Gateway>({ name, interface: iface, address, enabled })
  const cfg = (interfaces: Interface[], gateways: Gateway[]) =>
    fixture<Config>({ interfaces, gateways })

  it('is not two ways out for an IPv4 and an IPv6 gateway on one link', () => {
    const one = cfg(
      [link('eth0', 'static', 'static')],
      [gw('v4', 'eth0', '192.0.2.1'), gw('v6', 'eth0', '2001:db8::1')],
    )
    expect(canFailover(one)).toBe(false)
    const two = cfg(
      [link('eth0', 'static', 'none'), link('eth1', 'static', 'none')],
      [gw('a', 'eth0', '192.0.2.1'), gw('b', 'eth1', ' 198.51.100.1 ')],
    )
    expect(canFailover(two)).toBe(true)
    const off = cfg(two.interfaces ?? [], [
      gw('a', 'eth0', '192.0.2.1'),
      gw('b', 'eth1', '198.51.100.1', false),
    ])
    expect(canFailover(off)).toBe(false)
    const ifaceOff = cfg(
      [link('eth0', 'dhcp', 'slaac'), link('eth1', 'dhcp', 'slaac', { enabled: false })],
      [gw('a', 'eth0'), gw('b', 'eth1')],
    )
    expect(canFailover(ifaceOff)).toBe(false)
    expect(canFailover(null)).toBe(false)
    expect(canFailover(undefined)).toBe(false)
  })

  it('reads the families a gateway carries the default route in', () => {
    const c = cfg(
      [
        link('eth0', 'static', 'slaac'),
        link('eth1', 'dhcp', 'slaac', { enabled: false }),
        link('br0', 'dhcp', 'none', { bridge: fixture({ members: ['eth3'] }) }),
        link('eth3', 'none', 'none'),
        link('wg0', 'static', 'none', { wireguard: fixture({}) }),
        link('ovpn0', 'none', 'none', { openvpn: fixture({}) }),
        link('ts0', 'none', 'none', { tailscale: fixture({}) }),
      ],
      [],
    )
    expect(gatewayDefaultRouteFamilies(c, gw('learned', 'eth0'))).toEqual({ v4: false, v6: true })
    expect(gatewayDefaultRouteFamilies(c, gw('blank', 'eth0', '   '))).toEqual({
      v4: false,
      v6: true,
    })
    expect(gatewayDefaultRouteFamilies(c, gw('offLearned', 'eth1'))).toEqual({
      v4: false,
      v6: false,
    })
    expect(gatewayDefaultRouteFamilies(c, gw('offStatic', 'eth1', '198.51.100.1'))).toEqual({
      v4: false,
      v6: false,
    })
    expect(gatewayDefaultRouteFamilies(c, gw('portStatic', 'eth3', '198.51.100.1'))).toEqual({
      v4: false,
      v6: false,
    })
    expect(gatewayDefaultRouteFamilies(c, gw('vpn', 'wg0'))).toEqual({ v4: false, v6: false })
    expect(gatewayDefaultRouteFamilies(c, gw('wgStatic', 'wg0', '10.66.1.1'))).toEqual({
      v4: true,
      v6: false,
    })
    expect(gatewayDefaultRouteFamilies(c, gw('ovpnStatic', 'ovpn0', '10.8.0.1'))).toEqual({
      v4: false,
      v6: false,
    })
    expect(gatewayDefaultRouteFamilies(c, gw('exit', 'ts0'))).toEqual({ v4: false, v6: false })
    expect(gatewayDefaultRouteFamilies(c, gw('exitStatic', 'ts0', '100.64.0.1'))).toEqual({
      v4: false,
      v6: false,
    })
    expect(gatewayDefaultRouteFamilies(c, gw('gone', 'eth9'))).toEqual({ v4: true, v6: true })
    for (const bad of ['192.0.2', 'example.com', 'fe80::1%eth0', '192.0.2.1/24', '192.0.2.01']) {
      expect(gatewayDefaultRouteFamilies(c, gw('bad', 'eth0', bad))).toEqual({
        v4: false,
        v6: false,
      })
    }
    expect(gatewayDefaultRouteFamilies(null, gw('learned', 'eth0'))).toEqual({
      v4: false,
      v6: false,
    })
  })

  it('says why no gateway can follow a route', () => {
    const c = cfg(
      [
        link('eth0', 'static', 'slaac'),
        link('eth1', 'dhcp', 'none'),
        link('eth2', 'dhcp', 'slaac', { enabled: false }),
        link('br0', 'dhcp', 'none', { bridge: fixture({ members: ['eth3', 'eth6'] }) }),
        link('eth3', 'none', 'none'),
        link('bond0', 'dhcp', 'none', { bond: fixture<Bond>({ members: ['eth4'] }) }),
        link('eth4', 'none', 'none'),
        link('ppp0', 'ppp', 'none', { pppoe: fixture<PPPoE>({ parent: 'eth5' }) }),
        link('eth5', 'none', 'none'),
        link('wg0', 'dhcp', 'slaac', { wireguard: fixture({}) }),
        link('wg1', 'static', 'none', { enabled: false, wireguard: fixture({}) }),
        link('ovpn0', 'none', 'none', { openvpn: fixture({}) }),
        link('tailscale0', 'none', 'none', { tailscale: fixture({}) }),
      ],
      [],
    )
    const route = (iface: string, address: string, family: string, protocol: string) => ({
      interface: iface,
      address,
      family,
      protocol,
    })
    const why = (r: ReturnType<typeof route>) => unfollowableReason(c, r)
    expect(why(route('eth0', '192.0.2.1', 'IPv4', 'dhcp'))).toMatch(/eth0.*IPv4/)
    expect(why(route('eth0', '192.0.2.1', '', 'dhcp'))).toMatch(/eth0.*IPv4/)
    expect(why(route('eth1', 'fe80::1', 'IPv6', 'ra'))).toMatch(/eth1.*IPv6/)
    expect(why(route('eth1', 'fe80::1', '', 'ra'))).toMatch(/eth1.*IPv6/)
    expect(why(route('wg0', '198.51.100.9', 'IPv4', 'dhcp'))).toContain('wg0')
    expect(why(route('wg0', 'fe80::9', 'IPv6', 'ra'))).toContain('wg0')
    expect(why(route('wg0', '10.66.1.1', 'IPv4', 'static'))).toMatch(/wg0.*tunnel/)
    expect(why(route('wg1', '10.66.1.1', 'IPv4', 'static'))).toMatch(/wg1.*tunnel/)
    expect(why(route('ovpn0', '10.8.0.1', 'IPv4', 'static'))).toMatch(/ovpn0.*tunnel/)
    expect(why(route('tailscale0', '100.64.0.1', 'IPv4', 'kernel'))).toMatch(
      /tailscale0.*Tailscale/,
    )
    expect(why(route('eth3', '198.51.100.1', 'IPv4', 'static'))).toMatch(/eth3.*br0/)
    expect(why(route('eth6', '198.51.100.1', 'IPv4', 'static'))).toMatch(/eth6.*br0/)
    expect(why(route('eth4', '198.51.100.1', 'IPv4', 'static'))).toMatch(/eth4.*bond0/)
    expect(why(route('eth5', '198.51.100.1', 'IPv4', 'static'))).toMatch(/eth5.*ppp0/)
    expect(why(route('eth2', '198.51.100.1', 'IPv4', 'dhcp'))).toContain('eth2')
    expect(why(route('eth9', '198.51.100.1', 'IPv4', 'static'))).toContain('eth9')

    expect(why(route('eth0', '192.0.2.1', 'IPv4', 'static'))).toBe('')
    expect(why(route('eth0', '192.0.2.1', 'IPv4', 'boot'))).toBe('')
    expect(why(route('eth0', '', 'IPv4', 'boot'))).toMatch(/eth0.*IPv4/)
    expect(why(route('eth0', 'fe80::1', 'IPv6', 'ra'))).toBe('')
    expect(why(route('eth1', '198.51.100.1', 'IPv4', 'dhcp'))).toBe('')
    expect(why(route('ppp0', '', 'IPv4', 'boot'))).toBe('')
    expect(why(route('ppp0', '198.51.100.1', 'IPv4', 'boot'))).toBe('')
    expect(why(route('ppp0', '', 'IPv6', 'boot'))).toMatch(/ppp0.*IPv6/)
    expect(why(route('wg0', '', 'IPv4', 'boot'))).toMatch(/wg0.*tunnel/)
    expect(unfollowableReason(null, route('eth0', '192.0.2.1', 'IPv4', 'dhcp'))).toBe('')
  })

  it('lets a learning gateway claim only routes of a family it learns', () => {
    const c = cfg(
      [
        link('eth0', 'static', 'slaac'),
        link('eth1', 'dhcp', 'slaac', { enabled: false }),
        link('br0', 'dhcp', 'none', { bridge: fixture({ members: ['eth3'] }) }),
        link('eth3', 'none', 'none'),
        link('wg0', 'static', 'none', { wireguard: fixture({}) }),
        link('ovpn0', 'none', 'none', { openvpn: fixture({}) }),
        link('tailscale0', 'none', 'none', { tailscale: fixture({}) }),
      ],
      [],
    )
    const learned = gw('learned', 'eth0')
    expect(
      gatewayClaimsRoute(c, learned, { interface: 'eth0', address: 'fe80::1', family: 'IPv6' }),
    ).toBe(true)
    expect(
      gatewayClaimsRoute(c, learned, { interface: 'eth0', address: 'fe80::1', family: '' }),
    ).toBe(true)
    expect(
      gatewayClaimsRoute(c, learned, { interface: 'eth0', address: '203.0.113.1', family: 'IPv4' }),
    ).toBe(false)
    expect(
      gatewayClaimsRoute(c, gw('vpn', 'wg0'), {
        interface: 'wg0',
        address: '10.9.0.2',
        family: '',
      }),
    ).toBe(false)
    expect(
      gatewayClaimsRoute(c, gw('v4', 'eth0', '203.0.113.1'), {
        interface: 'eth0',
        address: '203.0.113.1',
        family: 'IPv4',
      }),
    ).toBe(true)
    expect(
      gatewayClaimsRoute(c, gw('v6', 'eth0', ' 2001:0DB8::1 '), {
        interface: 'eth0',
        address: '2001:db8::1',
        family: 'IPv6',
      }),
    ).toBe(true)
    expect(
      gatewayClaimsRoute(c, gw('offLearned', 'eth1'), {
        interface: 'eth1',
        address: '198.51.100.1',
        family: 'IPv4',
      }),
    ).toBe(false)
    expect(
      gatewayClaimsRoute(c, gw('offStatic', 'eth1', '198.51.100.1'), {
        interface: 'eth1',
        address: '198.51.100.1',
        family: 'IPv4',
      }),
    ).toBe(false)
    expect(
      gatewayClaimsRoute(c, gw('portStatic', 'eth3', '198.51.100.1'), {
        interface: 'eth3',
        address: '198.51.100.1',
        family: 'IPv4',
      }),
    ).toBe(false)
    expect(
      gatewayClaimsRoute(c, gw('ovpnStatic', 'ovpn0', '10.8.0.1'), {
        interface: 'ovpn0',
        address: '10.8.0.1',
        family: 'IPv4',
      }),
    ).toBe(false)
    expect(
      gatewayClaimsRoute(c, gw('tsStatic', 'tailscale0', '100.64.0.1'), {
        interface: 'tailscale0',
        address: '100.64.0.1',
        family: 'IPv4',
      }),
    ).toBe(false)
    expect(
      gatewayClaimsRoute(c, gw('wgStatic', 'wg0', '10.9.0.2'), {
        interface: 'wg0',
        address: '10.9.0.2',
        family: 'IPv4',
      }),
    ).toBe(true)
  })

  it('suggests a free gateway name and next priority against the draft', () => {
    expect(gatewayNameFor('eth0')).toBe('gw_eth0')
    expect(gatewayNameFor('enp8s0.101')).toBe('gw_enp8s0_101')
    expect(gatewayNameFor('ETH-1')).toBe('gw_eth_1')
    expect(gatewayNameFor('0bad')).toBe('gw_gw')
    expect(gatewayNameFor('')).toBe('gw_gw')

    const empty = cfg([link('eth0', 'static', 'static')], [])
    expect(
      suggestGateway(empty, { interface: 'eth0', address: '192.0.2.1', protocol: 'static' }),
    ).toEqual({
      name: 'gw_eth0',
      enabled: true,
      interface: 'eth0',
      address: '192.0.2.1',
    })

    const taken = fixture<Config>({
      interfaces: [link('eth0', 'static', 'static')],
      gateways: [gw('gw_eth0', 'eth0', '192.0.2.1')],
      gatewayGroups: [fixture({ name: 'gw_eth02' })],
    })
    expect(
      suggestGateway(taken, { interface: 'eth0', address: '2001:db8::1', protocol: 'static' }),
    ).toEqual({
      name: 'gw_eth03',
      enabled: true,
      interface: 'eth0',
      address: '2001:db8::1',
      priority: 1,
    })
    expect(
      suggestGateway(taken, { interface: 'eth0', address: 'fe80::1', protocol: 'ra' }),
    ).toEqual({
      name: 'gw_eth03',
      enabled: true,
      interface: 'eth0',
      priority: 1,
    })
    expect(suggestGateway(null, { interface: 'eth0', address: '', protocol: 'static' })).toEqual({
      name: 'gw_eth0',
      enabled: true,
      interface: 'eth0',
    })
    const ppp = cfg([link('ppp0', 'ppp', 'ppp', { pppoe: fixture<PPPoE>({ parent: 'eth5' }) })], [])
    expect(suggestGateway(ppp, { interface: 'ppp0', address: '', protocol: 'boot' })).toEqual({
      name: 'gw_ppp0',
      enabled: true,
      interface: 'ppp0',
    })
    expect(
      suggestGateway(ppp, { interface: 'ppp0', address: '198.51.100.1', protocol: 'boot' }),
    ).toEqual({
      name: 'gw_ppp0',
      enabled: true,
      interface: 'ppp0',
    })
    expect(
      suggestGateway(empty, { interface: 'eth0', address: '192.0.2.1', protocol: 'boot' }),
    ).toEqual({
      name: 'gw_eth0',
      enabled: true,
      interface: 'eth0',
      address: '192.0.2.1',
    })
    const many = Array.from({ length: 256 }, (_, i) => gw(`g${i}`, 'eth0', '192.0.2.1'))
    expect(
      suggestGateway(cfg([link('eth0', 'dhcp', 'none')], many), {
        interface: 'eth0',
        address: '192.0.2.1',
        protocol: 'dhcp',
      }).priority,
    ).toBe(255)
  })
})
