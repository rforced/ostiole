import { describe, expect, it } from 'vitest'

import { facesInternet, hostSide, isTunnel, portMaster } from '@/lib/interfaces'
import type { Config } from '@/lib/types.gen'
import { fixture } from '@/test/fixtures'

import cases from './faces-internet.json'

describe('isTunnel', () => {
  it('recognises WireGuard and OpenVPN interfaces alone', () => {
    expect(isTunnel({ wireguard: { privateKey: 'x' } })).toBe(true)
    expect(isTunnel({ openvpn: { remotes: [], caPem: 'x' } })).toBe(true)
    expect(isTunnel({})).toBe(false)
    expect(isTunnel(null)).toBe(false)
  })
})

describe('facesInternet', () => {
  // The server reads the same cases, so the two cannot drift.
  it.each(Object.entries(cases.facesInternet))('%s faces the internet: %s', (name, want) => {
    expect(facesInternet(cases.config as unknown as Config, name)).toBe(want)
  })

  it('reads nothing into a missing configuration', () => {
    expect(facesInternet(null, 'eth0')).toBe(false)
  })
})

describe('hostSide', () => {
  const hostSet = new Set(cases.hostSide)
  const names = [...new Set([...Object.keys(cases.facesInternet), ...cases.hostSide])]

  // The server reads the same cases, so the two cannot drift.
  it.each(names)('%s is host-side', (name) => {
    expect(hostSide(cases.config as unknown as Config, name)).toBe(hostSet.has(name))
  })

  it('reads nothing into a missing configuration', () => {
    expect(hostSide(null, 'eth1')).toBe(false)
  })
})

describe('portMaster', () => {
  it('finds the bridge, bond, or PPPoE session owning a port', () => {
    const cfg = fixture<Config>({
      interfaces: [
        fixture({ name: 'br0', bridge: { members: ['eth1'] } }),
        fixture({ name: 'bond0', bond: { members: ['eth2'] } }),
        fixture({ name: 'ppp0', pppoe: { parent: 'eth3' } }),
        fixture({ name: 'eth0' }),
      ],
    })
    expect(portMaster(cfg, 'eth1')).toBe('br0')
    expect(portMaster(cfg, 'eth2')).toBe('bond0')
    expect(portMaster(cfg, 'eth3')).toBe('ppp0')
    expect(portMaster(cfg, 'eth0')).toBe('')
    expect(portMaster(null, 'eth1')).toBe('')
  })
})
