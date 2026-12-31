import { RouterLinkStub, mount } from '@vue/test-utils'
import type { VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it } from 'vitest'

import { formatRate } from '@/lib/format'
import GatewaysCard from '@/views/dashboard/GatewaysCard.vue'
import type { GatewayStatus, GatewayStrip, WirelessClient } from '@/lib/types.gen'
import { useAuthStore } from '@/stores/auth'
import { fixture, must, sessionOf } from '@/test/fixtures'
import InterfaceSummary from '@/views/dashboard/InterfaceSummary.vue'
import RecentBlocksCard from '@/views/dashboard/RecentBlocksCard.vue'
import RecentLeasesCard from '@/views/dashboard/RecentLeasesCard.vue'
import RouterCard from '@/views/dashboard/RouterCard.vue'
import ServicesCard from '@/views/dashboard/ServicesCard.vue'
import SystemLoadCard from '@/views/dashboard/SystemLoadCard.vue'
import WirelessCard from '@/views/dashboard/WirelessCard.vue'

/** A small router with a quarter of its memory and a few connections in use. */
function reading(over = {}) {
  return {
    cpuPercent: 12.4,
    cores: 2,
    threads: 4,
    load1: 0.1,
    load5: 0.05,
    load15: 0.01,
    memTotal: 4_000_000_000,
    memAvailable: 3_000_000_000,
    swapTotal: 0,
    swapFree: 0,
    uptimeSeconds: 90_000,
    filesystems: [{ path: '/', total: 20_000_000_000, free: 15_000_000_000 }],
    conntrack: { count: 2113, max: 65536 },
    ...over,
  }
}

const meters = (w: VueWrapper) => w.findAll('[role="meter"]').map((m) => m.attributes('aria-label'))
/** Body rows; the test renderer stubs the transition group that would wrap them. */
const rows = (w: VueWrapper) => w.findAll('tr').filter((r) => r.find('td').exists())

describe('SystemLoadCard', () => {
  it('keeps its shape before the first reading', () => {
    const w = mount(SystemLoadCard, { props: { stats: null } })
    expect(meters(w)).toEqual(['CPU usage', 'Memory usage', 'Disk usage'])
    expect(w.text()).toContain('no reading yet')
  })

  it('holds placeholders rather than dashes until the first read answers', () => {
    const w = mount(SystemLoadCard, { props: { stats: null, loaded: false } })
    expect(meters(w)).toEqual(['CPU usage', 'Memory usage', 'Disk usage'])
    expect(w.attributes('aria-busy')).toBe('true')
    expect(w.text()).toContain('Reading…')
    expect(w.text()).not.toContain('no reading yet')
    expect(w.text()).not.toContain('—')
    expect(w.findAll('.skeleton').length).toBeGreaterThan(3)
  })

  it('names the cores and the threads on a chip with SMT', () => {
    const w = mount(SystemLoadCard, { props: { stats: reading() } })
    expect(w.find('[data-meter="CPU"]').text()).toContain('2 cores, 4 threads')
  })

  it('names the cores alone when there is a thread on each', () => {
    const w = mount(SystemLoadCard, { props: { stats: reading({ cores: 4, threads: 4 }) } })
    const cpu = w.find('[data-meter="CPU"]').text()
    expect(cpu).toContain('4 cores')
    expect(cpu).not.toContain('thread')
  })

  it('falls back to the threads when the kernel has no topology', () => {
    const w = mount(SystemLoadCard, { props: { stats: reading({ cores: 0, threads: 8 }) } })
    expect(w.find('[data-meter="CPU"]').text()).toContain('8 threads')
  })

  it('shows the connection table against its limit', () => {
    const w = mount(SystemLoadCard, { props: { stats: reading() } })
    expect(meters(w)).toContain('States usage')
    const states = w.find('[data-meter="States"]')
    expect(states.text()).toContain('3%')
    expect(states.text()).toContain('2,113 of 65,536')
    expect(states.find('[role="meter"]').attributes('aria-valuenow')).toBe('3')
  })

  it('leaves the connection table out when the kernel has none', () => {
    const w = mount(SystemLoadCard, { props: { stats: reading({ conntrack: undefined }) } })
    expect(meters(w)).toEqual(['CPU usage', 'Memory usage', 'Disk usage'])
    expect(w.text()).not.toContain('States')
  })

  it('warns when the connection table is nearly full', () => {
    const w = mount(SystemLoadCard, {
      props: { stats: reading({ conntrack: { count: 60_000, max: 65536 } }) },
    })
    const states = w.find('[data-meter="States"]')
    expect(states.text()).toContain('critical')
    expect(states.find('.meter-fill').classes()).toContain('bg-bad-fill')
  })
})

describe('GatewaysCard', () => {
  const stubs = { RouterLink: RouterLinkStub }
  const watched: GatewayStatus = {
    name: 'gw_wan',
    interface: 'wan0',
    address: '203.0.113.1',
    priority: 1,
    metric: 100,
    span: 0,
    unknown: false,
    online: true,
    active: true,
    latencyMs: 12.34,
    lossPercent: 0,
  }
  const stray = {
    address: 'fe80::1',
    interface: 'wan1',
    family: 'IPv6',
    metric: 1024,
    protocol: 'ra',
  }

  it('lists a watched gateway with its health', () => {
    const w = mount(GatewaysCard, { props: { gateways: [watched] }, global: { stubs } })
    expect(w.text()).toContain('gw_wan')
    expect(w.text()).toContain('12.3 ms')
    expect(w.text()).toContain('active')
    expect(w.find('[data-unwatched]').exists()).toBe(false)
    expect(w.text()).toContain('Manage gateways')
  })

  it('lists an unwatched default route and says what that costs', () => {
    const w = mount(GatewaysCard, {
      props: { gateways: [watched], unwatched: [stray] },
      global: { stubs },
    })
    const row = w.find('[data-unwatched]')
    expect(row.text()).toContain('wan1')
    expect(row.text()).toContain('fe80::1 · ra')
    expect(row.text()).toContain('not watched')
    expect(w.text()).toContain('keeps no history and cannot fail over')
    expect(w.findComponent(RouterLinkStub).props('to')).toBe('/routing')
  })

  // A day of ten-minute cells under each gateway, once the strips are read;
  // none where the router keeps no history.
  it("draws each gateway's day under it", () => {
    const cells: { start: number; kind?: string; down?: number; latencyMs?: number }[] = Array.from(
      { length: 144 },
      (_, i) => ({ start: 1_790_000_000 + i * 600 }),
    )
    cells[140] = { ...must(cells[140]), kind: 'down', down: 4 }
    cells[141] = { ...must(cells[141]), kind: 'up', latencyMs: 12 }
    const strip = {
      name: 'gw_wan',
      cells,
      down: 240,
      worstLatencyMs: 12,
      worstLossPercent: 100,
      families: 1,
    }
    let w = mount(GatewaysCard, {
      props: { gateways: [watched], strips: [strip] },
      global: { stubs },
    })
    expect(w.find('[data-strip]').text()).toContain(
      'Down 4m · worst 12.0 ms · worst 100% lost · to the next hop',
    )
    expect(w.findAll('rect[data-kind]').map((r) => r.attributes('data-kind'))).toEqual([
      'down',
      'up',
    ])
    w = mount(GatewaysCard, { props: { gateways: [watched], strips: [] }, global: { stubs } })
    expect(w.find('[data-strip]').exists()).toBe(false)
  })

  it("gives each family's figures a line of its own", () => {
    const both = {
      ...watched,
      families: [
        { family: 'IPv4', online: true, unknown: false, latencyMs: 12.34, lossPercent: 0 },
        { family: 'IPv6', online: true, unknown: false, latencyMs: 15.5, lossPercent: 25 },
      ],
    }
    const w = mount(GatewaysCard, { props: { gateways: [both] }, global: { stubs } })
    const cells = must(w.findAll('tbody tr')[0]).findAll('td')
    expect(
      must(cells[2])
        .findAll('div')
        .map((d) => d.text()),
    ).toEqual(['IPv4 12.3 ms', 'IPv6 15.5 ms'])
    expect(
      must(cells[3])
        .findAll('div')
        .map((d) => d.text()),
    ).toEqual(['IPv4 0%', 'IPv6 25%'])
  })

  it('says a gateway that never answered is not down, and what to do', () => {
    const never = { ...watched, online: false, active: false, neverAnswered: true }
    const strip = fixture<GatewayStrip>({ name: 'gw_wan', monitor: '192.0.2.53', cells: [] })
    const w = mount(GatewaysCard, {
      props: { gateways: [never], strips: [strip] },
      global: { stubs },
    })
    expect(w.find('.badge').text()).toBe('never answered')
    expect(w.text()).toContain('Check the monitor address, or remove the gateway.')
  })
})

describe('RouterCard', () => {
  const stubs = { RouterLink: RouterLinkStub }

  it('folds the firewall and the daemon into one card', () => {
    const w = mount(RouterCard, {
      props: {
        status: { configured: true, tableLoaded: true, network: 'networkd' },
        summary: { hostname: 'fw', rules: 3, zones: 2, revisions: 4 },
        health: { status: 'ok', version: 'v0.9.0', commit: 'abc1234' },
        update: { latest: 'v0.9.1' },
      },
      global: { stubs },
    })
    const text = w.text()
    expect(text).toContain('fw')
    expect(text).toContain('v0.9.0')
    expect(text).toContain('abc1234')
    expect(text).toContain('loaded')
    expect(text).toContain('3 rules in 2 zones')
    expect(text).toContain('networkd')
    expect(text).toContain('v0.9.1')
    expect(text).toContain('4 ·')
  })

  it('sends the ruleset row to Diagnostics › Ruleset', () => {
    const w = mount(RouterCard, {
      props: {
        status: { configured: true, tableLoaded: true, network: 'networkd' },
        summary: { hostname: 'fw', rules: 3, zones: 2, revisions: 4 },
        health: {},
      },
      global: { stubs },
    })
    const link = w
      .findAllComponents(RouterLinkStub)
      .find((l) => l.props('to') === '/diagnostics/ruleset')
    expect(link?.text()).toBe('inspect under Diagnostics › Ruleset')
    expect(w.findAllComponents(RouterLinkStub).map((l) => l.props('to'))).not.toContain(
      '/firewall/rules',
    )
  })

  it('says when the ruleset is not in the kernel', () => {
    const w = mount(RouterCard, {
      props: { status: { configured: true, tableLoaded: false, network: 'none' }, health: {} },
      global: { stubs },
    })
    expect(w.text()).toContain('not loaded')
    expect(w.text()).not.toContain('Update')
  })

  it('states no counts before the overview has given any', () => {
    const w = mount(RouterCard, {
      props: {
        status: { configured: true, tableLoaded: true, network: 'networkd' },
        loaded: false,
      },
      global: { stubs },
    })
    expect(w.attributes('aria-busy')).toBe('true')
    expect(w.text()).toContain('Hostname')
    expect(w.text()).toContain('Reading…')
    expect(w.text()).not.toContain('0 rules')
    expect(w.text()).not.toContain('loaded')
  })
})

describe('RecentBlocksCard', () => {
  const stubs = { RouterLink: RouterLinkStub }

  it('lists refusals with who refused them', () => {
    const w = mount(RecentBlocksCard, {
      props: {
        blocks: [
          {
            time: '2026-09-19T12:00:00Z',
            prefix: '',
            family: 'IPv4',
            length: 60,
            kind: 'default-drop',
            action: 'drop',
            proto: 'tcp',
            in: 'wan0',
            src: '203.0.113.9',
            srcPort: 51000,
            dst: '198.51.100.1',
            dstPort: 22,
          },
          {
            time: '2026-09-19T11:59:00Z',
            prefix: '',
            family: 'IPv4',
            length: 60,
            kind: 'rule',
            ruleId: 'block-iot',
            action: 'reject',
            proto: 'udp',
            src: '10.0.0.5',
            dst: '8.8.8.8',
            dstPort: 53,
          },
        ],
      },
      global: { stubs },
    })
    const body = rows(w)
    expect(body).toHaveLength(2)
    expect(must(body[0]).text()).toContain('203.0.113.9:51000')
    expect(must(body[0]).text()).toContain('default drop')
    expect(must(body[0]).text()).toContain('drop · tcp · wan0')
    expect(must(body[1]).text()).toContain('block-iot')
    // A reject answered the sender back; a drop did not, and the row says which.
    expect(must(body[1]).text()).toContain('reject · udp')
    expect(w.findComponent(RouterLinkStub).props('to')).toBe('/firewall/log')
  })

  it('names the source guards and stays quiet about an unrecorded verdict', () => {
    const w = mount(RecentBlocksCard, {
      props: {
        blocks: [
          {
            time: '2026-09-19T12:00:00Z',
            prefix: '',
            family: 'IPv4',
            length: 60,
            kind: 'block-bogons',
            action: 'drop',
            proto: 'tcp',
          },
          // Logged before the verdict went into the prefix.
          {
            time: '2026-09-19T11:59:00Z',
            prefix: '',
            family: 'IPv4',
            length: 60,
            kind: 'zone-drop',
            zone: 'guest',
            proto: 'udp',
          },
        ],
      },
      global: { stubs },
    })
    const body = rows(w)
    expect(must(body[0]).text()).toContain('bogon source')
    expect(must(body[1]).text()).toContain('guest default')
    expect(must(body[1]).text()).not.toContain('·')
  })

  // Unbroken, a long IPv6 address squeezed By to a word a line.
  it('breaks an address only after a colon', () => {
    const w = mount(RecentBlocksCard, {
      props: {
        blocks: [
          {
            time: '2026-09-19T12:00:00Z',
            prefix: '',
            family: 'IPv4',
            length: 60,
            kind: 'zone-drop',
            zone: 'wan',
            action: 'drop',
            proto: 'tcp',
            src: '2001:db8:beef::17',
            srcPort: 42249,
            dst: '192.0.2.10',
            dstPort: 8080,
          },
        ],
      },
      global: { stubs },
    })
    const tds = must(rows(w)[0]).findAll('td')
    const src = must(tds[1])
    const dst = must(tds[2])
    expect(src.text()).toBe('2001:db8:beef::17:42249')
    expect(src.findAll('wbr')).toHaveLength(5)
    expect(dst.text()).toBe('192.0.2.10:8080')
    expect(dst.findAll('wbr')).toHaveLength(1)
  })

  it('says so when nothing was refused', () => {
    const w = mount(RecentBlocksCard, { props: { blocks: [] }, global: { stubs } })
    expect(w.text()).toContain('No blocks.')
  })
})

describe('RecentLeasesCard', () => {
  const stubs = { RouterLink: RouterLinkStub }

  it('names clients and says how long each lease has left', () => {
    const soon = new Date(Date.now() + 2 * 3600 * 1000 + 90_000).toISOString()
    const w = mount(RecentLeasesCard, {
      props: {
        leases: [
          {
            ip: '10.0.0.7',
            family: 4,
            static: false,
            mac: 'aa:bb:cc:dd:ee:ff',
            hostname: 'laptop',
            expires: soon,
          },
          {
            ip: '10.0.0.8',
            family: 4,
            static: false,
            mac: '11:22:33:44:55:66',
            expires: '2020-01-01T00:00:00Z',
          },
          // A lease that never expires comes with no expiry.
          { ip: '10.0.0.9', family: 4, static: false, mac: '99:88:77:66:55:44' },
        ],
        total: 12,
      },
      global: { stubs },
    })
    const body = rows(w)
    expect(must(body[0]).text()).toContain('laptop')
    expect(must(body[0]).text()).toContain('2h 1m left')
    expect(must(body[1]).text()).toContain('11:22:33:44:55:66')
    expect(must(body[1]).text()).toContain('expired')
    expect(must(body[2]).text()).toContain('never')
    expect(w.text()).toContain('All 12 leases')
    expect(w.findComponent(RouterLinkStub).props('to')).toBe('/services/dhcp#leases')
  })
})

describe('WirelessCard', () => {
  const stubs = { RouterLink: RouterLinkStub }
  const client = (i: number) =>
    fixture<WirelessClient>({
      mac: `00:00:00:00:00:${String(i).padStart(2, '0')}`,
      interface: 'wlan0',
      ssid: 'Home',
      hostname: i === 1 ? 'phone' : '',
      address: i === 1 ? '10.0.0.20' : '',
      signalDbm: -50 - i,
      connectedSeconds: 3700,
    })

  it('counts clients per network and shows the first few', () => {
    const w = mount(WirelessCard, {
      props: {
        wireless: {
          networks: [
            { interface: 'wlan0', ssid: 'Home', clients: 10 },
            { interface: 'wlan1', ssid: '', clients: 0 },
          ],
          clients: Array.from({ length: 10 }, (_, i) => client(i + 1)),
        },
      },
      global: { stubs },
    })
    expect(w.text()).toContain('Home')
    expect(w.text()).toContain('10 clients')
    expect(w.text()).toContain('wlan1')
    expect(w.text()).toContain('0 clients')
    const body = rows(w)
    expect(body).toHaveLength(8)
    expect(must(body[0]).text()).toContain('phone')
    expect(must(body[0]).text()).toContain('10.0.0.20')
    expect(must(body[0]).text()).toContain('-51 dBm')
    expect(must(body[0]).text()).toContain('1h 1m')
    expect(w.text()).toContain('And 2 more')
    expect(w.findComponent(RouterLinkStub).props('to')).toBe('/wireless#clients')
  })

  it('shows a network with nobody on it', () => {
    const w = mount(WirelessCard, {
      props: {
        wireless: { networks: [{ interface: 'wlan0', ssid: 'Home', clients: 0 }], clients: [] },
      },
      global: { stubs },
    })
    expect(w.text()).toContain('No clients.')
    expect(w.text()).toContain('All clients')
  })
})

describe('ServicesCard', () => {
  const stubs = { RouterLink: RouterLinkStub }
  beforeEach(() => setActivePinia(createPinia()))
  /** The line under a term, spaces as a reader hears them. */
  function line(term: string, props: Record<string, unknown>) {
    const w = mount(ServicesCard, { props, global: { stubs } })
    const dd = must(
      must(w.findAll('dt').find((dt) => dt.text() === term)).element.nextElementSibling,
    )
    return (dd.textContent ?? '').replace(/\s+/g, ' ').trim()
  }
  const dnsLine = (dns: object) => line('DNS', { dns: { enabled: true, domain: 'lan', ...dns } })
  const dhcpLine = (dhcp: object) => line('DHCP', { dhcp: { enabled: true, ...dhcp } })

  // Each resolver mode keeps the other's servers, so the line says where
  // the mode in use sends names and nothing else.
  it('says where DNS goes for the resolver in use', () => {
    expect(dnsLine({ resolver: 'forward', upstreams: ['9.9.9.9', '149.112.112.112'] })).toBe(
      'lan · forwards to 9.9.9.9, 149.112.112.112',
    )
    expect(dnsLine({ resolver: 'tls', upstreams: ['dns.quad9.net'] })).toBe(
      'lan · DNS over TLS to dns.quad9.net',
    )
    expect(dnsLine({ resolver: 'recursive' })).toBe('lan · recursive')
  })

  it('says one lease and one host override in the singular', () => {
    expect(dhcpLine({ leases: 1, servers: 1 })).toBe('1 lease · 1 server')
    expect(dhcpLine({ leases: 1, capacity: 100, servers: 2 })).toBe('1 of 100 leases · 2 servers')
    expect(dnsLine({ overrides: 1 })).toBe('lan · 1 host override')
    expect(dnsLine({ overrides: 2 })).toBe('lan · 2 host overrides')
  })

  it('points at System › Services for those who may restart', () => {
    const links = (role: string) => {
      useAuthStore().user = sessionOf({ username: role, role })
      return mount(ServicesCard, { global: { stubs } })
        .findAllComponents(RouterLinkStub)
        .map((l) => l.props('to'))
    }
    expect(links('operator')).toContain('/system/services')
    expect(links('viewer')).not.toContain('/system/services')
  })

  it('shows the trouble badge word and detail on an active unit', () => {
    const w = mount(ServicesCard, {
      props: {
        services: [
          {
            name: 'Tailscale',
            unit: 'ostiole-tailscaled.service',
            state: 'active',
            want: true,
            trouble: 'removed',
            detail: 'Removed from the tailnet.',
          },
          {
            name: 'DHCP and DNS',
            unit: 'ostiole-dnsmasq.service',
            state: 'active',
            want: true,
            detail: 'ignored on healthy active unit',
          },
        ],
      },
      global: { stubs },
    })
    const dd = (term: string) =>
      must(must(w.findAll('dt').find((dt) => dt.text() === term)).element.nextElementSibling)
    expect(dd('Tailscale').textContent).toContain('removed')
    expect(dd('Tailscale').textContent).toContain('Removed from the tailnet.')
    expect(dd('Tailscale').querySelector('.badge-warn')).not.toBeNull()
    expect(dd('DHCP and DNS').textContent).toContain('running')
    expect(dd('DHCP and DNS').textContent).not.toContain('ignored on healthy active unit')
  })
})

describe('InterfaceSummary', () => {
  // A LAN sends what its hosts receive, so its down is what it sends, as
  // Traffic › Usage reads it. A WAN's down is what arrives.
  it('reads down towards the hosts on a link facing them', () => {
    const link = {
      configured: true,
      enabled: true,
      present: true,
      up: true,
      carrier: true,
      addresses: [],
    }
    const w = mount(InterfaceSummary, {
      props: {
        interfaces: [
          {
            ...link,
            name: 'eth0',
            zone: 'wan',
            external: true,
            rxBytes: 9_000_000,
            txBytes: 1_000,
          },
          {
            ...link,
            name: 'eth1',
            zone: 'lan',
            hostSide: true,
            rxBytes: 1_000,
            txBytes: 9_000_000,
          },
        ],
        rates: { eth0: { rx: 8_000_000, tx: 1_000 }, eth1: { rx: 1_000, tx: 8_000_000 } },
      },
    })
    const [wan, lan] = rows(w).map((r) =>
      r.find('[data-label="Traffic"]').text().replace(/\s+/g, ' '),
    )
    expect(lan).toBe(wan)
    const down = `down ${formatRate(8_000_000)}`
    expect(must(wan).slice(0, down.length)).toBe(down)
  })
})
