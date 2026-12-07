import { describe, expect, it } from 'vitest'

import { CONTACTS, COUNTRY_TABLE, LOGS, fullBytes, logSettings, totalBytes } from '@/lib/logs'
import type { Config, DNSServer, Proxy } from '@/lib/types.gen'
import { configOf, type DeepPartial } from '@/test/fixtures'

const serving = {
  enabled: true,
  sites: [{ id: 'shop', enabled: true }],
}

describe('logs', () => {
  it('fills in the defaults', () => {
    const s = logSettings(configOf({}))
    expect(s.firewall).toEqual({ on: true, entries: LOGS.firewall.entries })
    expect(s.queries.on).toBe(false)
    expect(s.events.on).toBe(false)
    expect(fullBytes('events')).toBe(LOGS.events.entries * LOGS.events.bytes)
  })

  // The proxy's requests cost memory only at the levels that keep them.
  it('counts the requests at Info and Debug', () => {
    const cfg: DeepPartial<Config> = {
      services: { proxy: { ...serving, requests: { entries: 4000 } } },
    }
    expect(logSettings(configOf(cfg)).requests.on).toBe(false)
    cfg.system = { logging: { level: 'info' } }
    expect(logSettings(configOf(cfg)).requests).toEqual({ on: true, entries: 4000 })
    expect(totalBytes(configOf(cfg))).toBe(
      LOGS.firewall.entries * 350 + LOGS.events.entries * 1536 + 4000 * 400,
    )
  })

  // Destinations bring a record of first contacts and, with Countries, a table.
  it('counts the first contacts and the country table with the destinations', () => {
    const traffic = { devices: true, destinations: { enabled: true, entries: 1000 } }
    const base = totalBytes(configOf({})) + 1000 * LOGS.destinations.bytes
    expect(totalBytes(configOf({ traffic }))).toBe(base + 1000 * CONTACTS.bytes)
    // The record keeps no more than its own bound, whatever the rows hold.
    const big = { devices: true, destinations: { enabled: true, entries: 500000 } }
    expect(totalBytes(configOf({ traffic: big }))).toBe(
      totalBytes(configOf({})) + 500000 * LOGS.destinations.bytes + CONTACTS.max * CONTACTS.bytes,
    )
    const countries = { ...traffic, destinations: { ...traffic.destinations, countries: true } }
    expect(totalBytes(configOf({ traffic: countries }))).toBe(
      base + 1000 * CONTACTS.bytes + COUNTRY_TABLE.registries,
    )
    expect(
      totalBytes(
        configOf({ traffic: countries, system: { maxmindLicenceKey: 'Abc0123456789xyz' } }),
      ),
    ).toBe(base + 1000 * CONTACTS.bytes + COUNTRY_TABLE.maxmind)
    expect(totalBytes(configOf({ traffic: { destinations: countries.destinations } }))).toBe(
      totalBytes(configOf({})),
    )
  })

  it('counts the DHCP log while the server is on at Info and Debug', () => {
    const cfg: DeepPartial<Config> = {
      services: { dhcp: { enabled: true, log: { entries: 500 } } },
    }
    expect(logSettings(configOf(cfg)).dhcp.on).toBe(false)
    cfg.system = { logging: { level: 'debug' } }
    expect(logSettings(configOf(cfg)).dhcp).toEqual({ on: true, entries: 500 })
  })

  // A query log or a proxy that is off costs nothing, whatever it is set to.
  it('counts only the logs that are on', () => {
    const dns: DeepPartial<DNSServer> = {
      enabled: true,
      queryLog: { enabled: true, entries: 2000 },
    }
    const proxy: DeepPartial<Proxy> = { ...serving, events: { entries: 3000 } }
    const cfg: DeepPartial<Config> = {
      system: { management: { firewallLog: { entries: 1000 } } },
      services: { dns, proxy },
    }
    expect(totalBytes(configOf(cfg))).toBe(1000 * 350 + 2000 * 150 + 3000 * 1536)
    dns.enabled = false
    proxy.enabled = false
    expect(totalBytes(configOf(cfg))).toBe(1000 * 350)
  })
})
