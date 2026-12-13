import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { h, type Component } from 'vue'

import ClearLogButton from '@/components/ClearLogButton.vue'
import { api, type Session } from '@/lib/api'
import { LAND_MS } from '@/lib/log'
import { eventValues } from '@/lib/proxyEvents'
import { matches } from '@/lib/search'
import { useProxyStatus } from '@/lib/proxyStatus'
import type {
  Config,
  LogfileStatus,
  LogLimitsInfo,
  Proxy,
  ProxyAccess,
  ProxyStatus as ProxyStatusReply,
  Stats,
  System,
  WaflogEntry,
  WAFProfile,
  WafEventsPage,
} from '@/lib/types.gen'
import { configOf, draftOf, fixture, must, type DeepPartial } from '@/test/fixtures'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import ProxyPage from '@/views/services/ProxyPage.vue'
import AccessDialog from '@/views/services/proxy/AccessDialog.vue'
import EventsTab from '@/views/services/proxy/EventsTab.vue'
import ExclusionDialog from '@/views/services/proxy/ExclusionDialog.vue'
import PoolsTab from '@/views/services/proxy/PoolsTab.vue'
import ProfileDialog from '@/views/services/proxy/ProfileDialog.vue'
import ProxyStatus from '@/views/services/proxy/ProxyStatus.vue'
import ServiceTab from '@/views/services/proxy/ServiceTab.vue'
import SiteDialog from '@/views/services/proxy/SiteDialog.vue'

vi.mock('@/lib/api', () => ({
  api: {
    proxy: { status: vi.fn(), events: vi.fn(), clearEvents: vi.fn() },
    systemStats: vi.fn(),
    logFiles: vi.fn(),
    logLimits: vi.fn(),
  },
  ApiError: class ApiError extends Error {},
}))

/** The stream the events tab opens; a test sends through the last one. */
let source: FakeSource | null = null
class FakeSource {
  onmessage: ((e: { data: string }) => void) | null = null
  constructor() {
    source = this
  }
  close() {}
}
const send = (e: WaflogEntry) => must(must(source).onmessage)({ data: JSON.stringify(e) })

type Store = ReturnType<typeof useConfigStore>

/** The draft's proxy block, which the test has already seen put in place. */
const proxyOf = (store: Store) => must(draftOf(store).services?.proxy)

// The page takes its tabs from the route; there is no router here.
vi.mock('@/lib/tabs', async () => {
  const { ref } = await import('vue')
  return { usePageTabs: () => ({ tabs: [], tab: ref('service') }) }
})

const stubs = { ConfirmButton: true, RouterLink: true }

function proxy(over: DeepPartial<Proxy> = {}): DeepPartial<Proxy> {
  return {
    enabled: true,
    pools: [{ id: 'web', upstreams: [{ address: '192.168.1.20:80' }] }],
    sites: [{ id: 'shop', enabled: true, hosts: ['shop.example.com'], pool: 'web' }],
    ...over,
  }
}

function config(over: DeepPartial<Config> = {}) {
  return configOf({
    version: 11,
    system: { management: { webPort: 8443, sshPort: 22 } },
    zones: [{ name: 'wan', external: true }, { name: 'lan' }],
    interfaces: [],
    rules: [],
    services: { proxy: proxy() },
    ...over,
  })
}

function status(over: DeepPartial<ProxyStatusReply> = {}) {
  return fixture<ProxyStatusReply>({
    setUp: true,
    running: true,
    release: 'v1.2.3',
    ports: { http: 80, https: 443, http3: false },
    upstreams: [],
    ...over,
  })
}

/** Mounts the strip with a saved and a draft configuration of our choosing. */
async function strip(
  st: ProxyStatusReply,
  { draft = config(), saved = config() }: { draft?: Config; saved?: Config } = {},
) {
  vi.mocked(api.proxy.status).mockResolvedValue(st)
  const store = useConfigStore()
  store.draft = draft
  store.saved = saved
  store.loaded = true
  const wrapper = mount(ProxyStatus, { global: { stubs } })
  await flushPromises()
  return wrapper
}

/** The word in the page header's badge, read the way ProxyPage reads it. */
function badge() {
  return mount({
    setup() {
      const { state } = useProxyStatus()
      return () => h('span', state.value)
    },
  }).text()
}

describe('ProxyStatus', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  it('names the command when the sidecar is not on the router', async () => {
    const wrapper = await strip(status({ setUp: false, running: false }))
    expect(wrapper.text()).toContain('ostiole repair --proxy')
  })

  it('points at the web UI setting when a listener takes its port', async () => {
    const draft = config({
      system: { management: { webPort: 443, sshPort: 22 } },
      services: { proxy: proxy() },
    })
    const wrapper = await strip(status(), { draft })
    expect(wrapper.text()).toContain('Port 443')
    expect(wrapper.text()).toContain('Change it under')
    expect(wrapper.html()).toContain('to="/system/general"')
  })

  // Switching it off is a draft edit until it is applied. The router is
  // still serving, and the badge is about the router.
  it('stays running while it is switched off only in the draft', async () => {
    const draft = config({ services: { proxy: { enabled: false } } })
    const wrapper = await strip(status(), { draft })
    expect(badge()).toBe('running')
    expect(wrapper.text()).toContain('v1.2.3')
  })

  it('says nothing beyond the badge when it is off', async () => {
    const off = config({ services: { proxy: { enabled: false } } })
    const wrapper = await strip(status({ running: false }), { draft: off, saved: off })
    expect(badge()).toBe('off')
    expect(wrapper.text()).toBe('')
  })

  it('asks for an apply while the site is only in the draft', async () => {
    const saved = config({ services: { proxy: { enabled: false } } })
    const wrapper = await strip(status({ running: false }), { saved })
    expect(badge()).toBe('off')
    expect(wrapper.text()).toContain('Apply the draft to start it.')
  })

  it('reports the release, the ports and the upstreams when it is running', async () => {
    const wrapper = await strip(
      status({
        ports: { http: 80, https: 443, http3: true },
        upstreams: [
          { address: 'a:80', healthy: true },
          { address: 'b:80', healthy: false },
        ],
      }),
    )
    expect(wrapper.text()).toContain('v1.2.3')
    expect(wrapper.text()).toContain('1 of 2 healthy')
  })

  it('says so when the unit is stopped', async () => {
    const wrapper = await strip(status({ running: false }))
    expect(wrapper.text()).toContain('Stopped.')
  })

  it('shows no key exchange row when the daemon sends none', async () => {
    const wrapper = await strip(status())
    expect(wrapper.text()).not.toContain('Key exchange')
  })

  it('says the key exchange is post-quantum and what a client without it gets', async () => {
    const wrapper = await strip(
      status({ keyExchange: { group: 'X25519MLKEM768', postQuantum: true } }),
    )
    expect(wrapper.text()).toContain('Key exchange')
    expect(wrapper.text()).toContain('Post-quantum (X25519MLKEM768)')
    expect(wrapper.text()).toContain('A client that lacks it connects without it.')
    expect(wrapper.findAll('dd .font-mono').map((e) => e.text())).toContain('X25519MLKEM768')
  })

  it('names a classical key exchange without comment', async () => {
    const wrapper = await strip(status({ keyExchange: { group: 'X25519', postQuantum: false } }))
    expect(wrapper.text()).toContain('Classical (X25519)')
    expect(wrapper.findAll('dd .font-mono').map((e) => e.text())).toContain('X25519')
    expect(wrapper.text()).not.toContain('Post-quantum')
    expect(wrapper.text()).not.toContain('A client that lacks it')
  })

  it.each([false, true])(
    'says the key exchange was not checked when the proxy gave no group (postQuantum %s)',
    async (postQuantum) => {
      const wrapper = await strip(status({ keyExchange: { group: '', postQuantum } }))
      expect(wrapper.find('dd.text-ink-muted').text()).toBe('Not checked')
      expect(wrapper.text()).not.toContain('Classical')
      expect(wrapper.text()).not.toContain('Post-quantum')
    },
  )

  it('leaves the key exchange out while the unit is stopped', async () => {
    const wrapper = await strip(
      status({ running: false, keyExchange: { group: 'X25519', postQuantum: false } }),
    )
    expect(wrapper.text()).not.toContain('Key exchange')
  })
})

function event(over: DeepPartial<WaflogEntry> = {}) {
  return fixture<WaflogEntry>({
    seq: 1,
    logged: '2026-09-20T14:02:11Z',
    time: '2026-09-20T14:02:11Z',
    id: 'XmQ1',
    site: 'shop',
    client: '192.168.1.55',
    method: 'GET',
    uri: '/?q=%3Cscript%3E',
    status: 200,
    verdict: 'would-block',
    engine: 'DetectionOnly',
    rules: [{ id: 941100, message: 'XSS Attack Detected', severity: 'critical' }],
    ...over,
  })
}

async function events(list: WaflogEntry[], draft = config(), memTotal = 8_000_000_000) {
  // The router searches and narrows the way the page's values say: the Go
  // side is tested against the same values.
  vi.mocked(api.proxy.events).mockImplementation((params: { verdict?: string; q?: string } = {}) =>
    Promise.resolve({
      entries: list.filter(
        (e) =>
          (!params.verdict || e.verdict === params.verdict) &&
          matches(params.q ?? '', eventValues(e)),
      ),
      held: list.length,
      more: false,
    } satisfies WafEventsPage),
  )
  vi.mocked(api.systemStats).mockResolvedValue(fixture<Stats>({ memTotal }))
  vi.mocked(api.logFiles).mockResolvedValue(fixture<LogfileStatus>({ enabled: false, logs: [] }))
  vi.mocked(api.logLimits).mockResolvedValue(fixture<LogLimitsInfo>({ memTotal: 0, ceilings: {} }))
  const store = useConfigStore()
  store.draft = draft
  store.saved = structuredClone(draft)
  store.loaded = true
  const wrapper = mount(EventsTab, { global: { stubs } })
  await flushPromises()
  return { wrapper, store }
}

/** The client column of each row, top to bottom. */
const clients = (w: VueWrapper) => w.findAll('tbody tr').map((r) => r.findAll('td')[2]?.text())

describe('EventsTab', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    vi.stubGlobal('EventSource', FakeSource)
  })

  it('says so when nothing has matched', async () => {
    const { wrapper } = await events([])
    expect(wrapper.text()).toContain('No events.')
    expect(api.proxy.events).toHaveBeenCalledWith({ limit: 200 }, expect.any(AbortSignal))
  })

  // Only memory holds the events while the router does not write the logs
  // to files, so a restart empties them.
  it('says a restart empties the events unless they go to files', async () => {
    let { wrapper } = await events([event()])
    expect(wrapper.text()).toContain('Kept in memory, so a restart empties it.')
    const draft = config()
    draft.system = { logging: { files: { enabled: true } } } as System
    ;({ wrapper } = await events([event()], draft))
    expect(wrapper.text()).not.toContain('a restart empties it')
    expect(wrapper.text()).toContain('Older ones are read from the files.')
  })

  // Live is on from the start. Off holds what arrives until it is on again,
  // and an event the first read already holds does not land twice.
  it('lands new events on top while Live is on, and holds them while it is off', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    try {
      const { wrapper } = await events([event({ seq: 7, client: '10.0.0.7' })])
      send(event({ seq: 7, client: '10.0.0.7' }))
      send(event({ seq: 8, client: '10.0.0.8' }))
      vi.advanceTimersByTime(LAND_MS)
      await flushPromises()
      expect(clients(wrapper)).toEqual(['10.0.0.8', '10.0.0.7'])

      const live = wrapper.findAll('button').find((b) => b.text() === 'Live')
      const toggle = must(live)
      expect(toggle.attributes('aria-pressed')).toBe('true')
      await toggle.trigger('click')
      send(event({ seq: 9, client: '10.0.0.9' }))
      vi.advanceTimersByTime(LAND_MS)
      await flushPromises()
      expect(clients(wrapper)).toEqual(['10.0.0.8', '10.0.0.7'])

      await toggle.trigger('click')
      expect(clients(wrapper)).toEqual(['10.0.0.9', '10.0.0.8', '10.0.0.7'])
    } finally {
      vi.useRealTimers()
    }
  })

  // The router searches once typing rests, and narrows to a verdict.
  it('asks the router to search and to narrow', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    try {
      const { wrapper } = await events([
        event({ seq: 2, client: '10.0.0.2', verdict: 'blocked' }),
        event({
          seq: 1,
          client: '10.0.0.1',
          rules: [{ id: 942100, message: 'SQL Injection Attack Detected via libinjection' }],
        }),
      ])
      const box = wrapper.find('input[type=search]')
      const search = async (q: string) => {
        await box.setValue(q)
        vi.advanceTimersByTime(250)
        await flushPromises()
      }
      await search('942100')
      expect(api.proxy.events).toHaveBeenLastCalledWith(
        { limit: 200, q: '942100' },
        expect.any(AbortSignal),
      )
      expect(clients(wrapper)).toEqual(['10.0.0.1'])
      await search('would block')
      expect(clients(wrapper)).toEqual(['10.0.0.1'])
      await search('nothing-like-this')
      expect(wrapper.text()).toContain('Nothing matches "nothing-like-this".')
      await search('')
      await wrapper.get('select[aria-label="Verdict"]').setValue('blocked')
      await flushPromises()
      expect(clients(wrapper)).toEqual(['10.0.0.2'])
    } finally {
      vi.useRealTimers()
    }
  })

  // The page's strip owns the status read, so it is mounted beside the tab.
  it('says no new events arrive while the proxy is off', async () => {
    const off = config({ services: { proxy: proxy({ enabled: false }) } })
    const { wrapper } = await events([event()], off)
    await strip(status({ running: false }), { draft: off, saved: off })
    expect(wrapper.text()).toContain('The proxy is off, so no new events arrive.')
    expect(clients(wrapper)).toEqual(['192.168.1.55'])
  })

  it('keeps how many events in the draft, and what that costs', async () => {
    const { wrapper, store } = await events([])
    expect(wrapper.text()).toContain('10,000 is the default. In memory, about 15.4 MB when full.')
    await wrapper.find('#events-entries').setValue('100000')
    expect(proxyOf(store).events).toEqual({ entries: 100000 })
    expect(wrapper.text()).toContain('In memory, about 154 MB when full.')
    // Emptied, the block leaves the draft rather than lingering empty.
    await wrapper.find('#events-entries').setValue('')
    expect(proxyOf(store).events).toBeUndefined()
  })

  it('badges each verdict', async () => {
    const { wrapper } = await events([
      event({ verdict: 'blocked', status: 403 }),
      event({ id: 'b', verdict: 'would-block' }),
      event({ id: 'c', verdict: 'matched' }),
    ])
    const text = wrapper.text()
    expect(text).toContain('blocked')
    expect(text).toContain('would block')
    expect(text).toContain('matched')
    expect(wrapper.findAll('.badge-bad')).toHaveLength(1)
    expect(wrapper.findAll('.badge-warn')).toHaveLength(1)
  })

  it('shows the path in the row and keeps the query behind a fold', async () => {
    const uri = '/videos/c1323c57/hls1/main/27.mp4?DeviceId=TW96aWxsYS81&ApiKey=ddfabda4c2ec'
    const { wrapper } = await events([event({ uri })])
    const summary = wrapper.find('summary')
    expect(summary.text()).toContain('GET /videos/c1323c57/hls1/main/27.mp4')
    expect(summary.text()).toContain('?…')
    expect(summary.text()).not.toContain('ApiKey')
    expect(summary.attributes('title')).toBe(`GET ${uri}`)
    expect(wrapper.find('details').text()).toContain('ApiKey=ddfabda4c2ec')
  })

  // Vue drops the space between the badge's element and the status's. An
  // event from before the proxy wrote statuses has none.
  it('shows the status beside the verdict', async () => {
    const { wrapper } = await events([
      event({ seq: 2, uri: '/login', verdict: 'blocked', status: 403 }),
      event({ seq: 1, uri: '/login', status: undefined }),
    ])
    const [blocked, older] = wrapper.findAll('tbody tr').map((tr) => must(tr.findAll('td')[4]))
    if (!blocked || !older) throw new Error('two rows expected')
    expect(blocked.text()).toMatch(/^blocked +· 403$/)
    expect(older.text()).toBe('would block')
    expect(wrapper.find('summary').text()).toBe('GET /login')
  })

  // The proxy logs a request when it ends: a row says when that was, and
  // how long a request such as a WebSocket was open before it.
  it('shows when an event was logged, and how long its request was open', async () => {
    const { wrapper } = await events([
      event({ seq: 2, time: '2026-09-20T13:14:00Z' }),
      event({ seq: 1, time: '2026-09-20T14:02:10Z' }),
    ])
    const [socket, request] = wrapper.findAll('tbody tr').map((tr) => must(tr.findAll('td')[0]))
    if (!socket || !request) throw new Error('two rows expected')
    const logged = new Date('2026-09-20T14:02:11Z').toLocaleString()
    expect(socket.text()).toContain(logged)
    const open = socket.get('div')
    expect(open.text()).toBe('open 48m')
    expect(open.attributes('title')).toBe(
      `Opened ${new Date('2026-09-20T13:14:00Z').toLocaleString()}`,
    )
    expect(request.text()).toBe(logged)
  })

  it('shows a rule that matched twice as one line with a count', async () => {
    const { wrapper } = await events([
      event({
        rules: [
          { id: 942100, message: 'SQL Injection Attack Detected via libinjection' },
          { id: 942100 },
        ],
      }),
    ])
    const chips = wrapper.findAll('.badge.font-mono')
    expect(chips).toHaveLength(1)
    expect(must(chips[0]).text()).toBe('942100')
    expect(wrapper.text()).toContain('×2')
  })

  // The proxy keeps a hundred matches of an event and counts the rest.
  it('says how many matches were not kept', async () => {
    const { wrapper } = await events([event({ moreMatches: 1901 })])
    expect(wrapper.text()).toContain('1,901 more matches not kept.')
    const quiet = await events([event()])
    expect(quiet.wrapper.text()).not.toContain('not kept')
  })

  // An IPv6 client wraps between its halves and nowhere else.
  it('keeps each half of an IPv6 client whole', async () => {
    const { wrapper } = await events([
      event({ seq: 2, client: '2001:db8:4f2a:1c00:9a3e:bd12:77c4:e09f' }),
      event({ seq: 1, client: '192.168.1.55' }),
    ])
    const [v6, v4] = wrapper.findAll('tbody tr').map((tr) => must(tr.findAll('td')[2]))
    if (!v6 || !v4) throw new Error('two rows expected')
    expect(v6.findAll('span').map((s) => s.text())).toEqual([
      '2001:db8:4f2a:1c00:',
      '9a3e:bd12:77c4:e09f',
    ])
    expect(v6.findAll('wbr')).toHaveLength(1)
    expect(v6.text()).toBe('2001:db8:4f2a:1c00:9a3e:bd12:77c4:e09f')
    expect(v4.findAll('span').map((s) => s.text())).toEqual(['192.168.1.55'])
  })

  // A row is drawn once, yet it follows the draft: a profile given to the
  // site offers the exclusions.
  it('offers no exclusion until the site has a profile', async () => {
    const { wrapper, store } = await events([event()])
    expect(wrapper.text()).toContain('The site has no WAF profile.')
    expect(wrapper.text()).not.toContain('Exclude on this path')
    store.proxy.wafProfiles = [{ id: 'strict' }]
    must(must(store.proxy.sites)[0]).waf = 'strict'
    await flushPromises()
    expect(wrapper.text()).not.toContain('The site has no WAF profile.')
    expect(wrapper.text()).toContain('Exclude on this path')
  })

  it('adds a rule to the draft, and opens the dialog to add it on a path', async () => {
    const draft = config({
      services: {
        proxy: proxy({
          wafProfiles: [{ id: 'strict' }],
          sites: [
            { id: 'shop', enabled: true, hosts: ['shop.example.com'], pool: 'web', waf: 'strict' },
          ],
        }),
      },
    })
    const { wrapper, store } = await events([event()], draft)
    const links = wrapper.findAll('button.link-action')
    await must(links[0]).trigger('click')
    expect(must(must(store.proxy.wafProfiles)[0]).exclusions).toEqual([
      { rule: '941100', description: 'XSS Attack Detected' },
    ])
    // The path can be cut down first, so it waits for the dialog.
    await must(links[1]).trigger('click')
    expect(must(must(store.proxy.wafProfiles)[0]).exclusions).toHaveLength(1)
    expect(wrapper.findComponent(ExclusionDialog).props()).toMatchObject({
      open: true,
      profile: 'strict',
      index: -1,
      exclusion: { rule: '941100', path: '/', description: 'XSS Attack Detected' },
    })
  })

  // Clear empties the router's events, files included, and reads them again.
  it('clears the router’s events', async () => {
    const held = [event()]
    const { wrapper } = await events(held)
    vi.mocked(api.proxy.clearEvents).mockImplementation(() => {
      held.splice(0)
      return Promise.resolve({ cleared: true })
    })
    const clear = wrapper.findComponent(ClearLogButton)
    expect(clear.props()).toMatchObject({ name: 'WAF events', noun: 'event', journal: true })
    clear.vm.$emit('confirm')
    await flushPromises()
    expect(api.proxy.clearEvents).toHaveBeenCalled()
    expect(wrapper.text()).toContain('No events.')
  })
})

describe('ProfileDialog', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  it('saves a profile whose exclusion came from the events tab', async () => {
    const profile = {
      id: 'watch',
      exclusions: [{ rule: '941100', description: 'XSS Attack Detected' }],
    }
    const store = useConfigStore()
    store.draft = config({ services: { proxy: proxy({ wafProfiles: [profile] }) } })
    store.loaded = true
    const wrapper = mount(ProfileDialog, {
      props: { open: true, profile },
      global: { stubs: { AppDialog: { template: '<div><slot /><slot name="footer" /></div>' } } },
    })
    await flushPromises()
    await wrapper.find('form').trigger('submit')
    expect(must(must(store.proxy.wafProfiles)[0]).exclusions).toEqual([
      { rule: '941100', description: 'XSS Attack Detected' },
    ])
  })

  // An unset threshold used to show 0, when the WAF runs at the default.
  it('shows an unset number as its default and saves only what was set', async () => {
    const profile = { id: 'watch', inboundThreshold: 10 }
    const store = useConfigStore()
    store.draft = config({ services: { proxy: proxy({ wafProfiles: [profile] }) } })
    store.loaded = true
    const wrapper = mount(ProfileDialog, {
      props: { open: true, profile },
      global: { stubs: { AppDialog: { template: '<div><slot /><slot name="footer" /></div>' } } },
    })
    await flushPromises()
    expect(wrapper.get<HTMLInputElement>('#waf-inbound').element.value).toBe('10')
    for (const [id, fallback] of [
      ['#waf-outbound', '4'],
      ['#waf-body', '12'],
    ] as const) {
      expect(wrapper.get<HTMLInputElement>(id).element.value).toBe('')
      expect(wrapper.get(id).attributes('placeholder')).toBe(fallback)
    }
    await wrapper.find('form').trigger('submit')
    expect(must(store.proxy.wafProfiles)[0]).toEqual({ id: 'watch', inboundThreshold: 10 })
  })

  // A body past the limit is refused unless the profile lets it through,
  // which only the switch says.
  it('passes larger bodies only when switched to', async () => {
    const profile = { id: 'vault', bodyLimitMB: 64 }
    const store = useConfigStore()
    store.draft = config({ services: { proxy: proxy({ wafProfiles: [profile] }) } })
    store.loaded = true
    const wrapper = mount(ProfileDialog, {
      props: { open: true, profile },
      global: { stubs: { AppDialog: { template: '<div><slot /><slot name="footer" /></div>' } } },
    })
    await flushPromises()
    expect(wrapper.text()).toContain('A larger one is refused, an upload too.')
    const pass = wrapper
      .findAll<HTMLInputElement>('input[type="checkbox"]')
      .find((i) => i.element.parentElement?.textContent?.includes('Let larger bodies through'))
    const switchOn = must(pass)
    expect(switchOn.element.checked).toBe(false)
    await switchOn.setValue(true)
    expect(wrapper.text()).toContain('Past it, a body goes through with the rest unread.')
    await wrapper.find('form').trigger('submit')
    expect(must(store.proxy.wafProfiles)[0]).toEqual({
      id: 'vault',
      bodyLimitMB: 64,
      passLargeBodies: true,
    })
  })

  // Each kind of AI crawler is saved only when it is logged or blocked, so
  // an untouched profile saves as it was and Allow everywhere drops the block.
  it('saves the AI crawler kinds that are set and nothing else', async () => {
    const profile = { id: 'blog', mode: 'block', aiCrawlers: { training: 'block', search: 'log' } }
    const store = useConfigStore()
    store.saved = withProxy(proxy({ wafProfiles: [profile] }))
    store.replaceDraft(store.saved)
    const mountIt = () =>
      mount(ProfileDialog, {
        props: { open: true, profile: must(store.proxy.wafProfiles)[0] },
        global: { stubs: { AppDialog: { template: '<div><slot /><slot name="footer" /></div>' } } },
      })
    let wrapper = mountIt()
    await flushPromises()
    expect(wrapper.get<HTMLSelectElement>('#waf-crawlers-training').element.value).toBe('block')
    expect(wrapper.get<HTMLSelectElement>('#waf-crawlers-search').element.value).toBe('log')
    expect(wrapper.get<HTMLSelectElement>('#waf-crawlers-assistants').element.value).toBe('')
    await wrapper.find('form').trigger('submit')
    expect(store.dirty).toBe(false)

    wrapper = mountIt()
    await flushPromises()
    await wrapper.get('#waf-crawlers-search').setValue('')
    await wrapper.get('#waf-crawlers-assistants').setValue('block')
    await wrapper.find('form').trigger('submit')
    expect(must(store.proxy.wafProfiles)[0]?.aiCrawlers).toEqual({
      training: 'block',
      assistants: 'block',
    })

    wrapper = mountIt()
    await flushPromises()
    for (const kind of ['training', 'assistants']) {
      await wrapper.get(`#waf-crawlers-${kind}`).setValue('')
    }
    await wrapper.find('form').trigger('submit')
    expect(must(store.proxy.wafProfiles)[0]).toEqual({ id: 'blog', mode: 'block' })
  })
})

/** Services as a saved configuration has them, with no proxy unless given. */
const withProxy = (p?: DeepPartial<Proxy>) =>
  config({ services: { dhcp: {}, dns: {}, ...(p && { proxy: p }) } })
const bare = () => withProxy()

function page({ draft = bare(), saved = bare() } = {}) {
  const store = useConfigStore()
  store.draft = draft
  store.saved = saved
  store.loaded = true
  const wrapper = mount(ProxyPage, { global: { stubs: { ...stubs, ProxyStatus: true } } })
  return { wrapper, store }
}

describe('ProxyPage', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  // Opening the page used to write a proxy into the draft, a change nobody
  // made that asked to be applied and stopped signing out.
  it('changes nothing by being opened, and nothing once put back', async () => {
    const { wrapper, store } = page()
    await flushPromises()
    expect(wrapper.find('#proxy-https').exists()).toBe(true)
    expect(store.dirty).toBe(false)

    const on = wrapper.get('input[aria-label="Reverse proxy enabled"]')
    await on.setValue(true)
    expect(proxyOf(store)).toEqual({ enabled: true })
    await on.setValue(false)
    expect(store.dirty).toBe(false)

    const https = wrapper.get('#proxy-https')
    await https.setValue('8443')
    expect(proxyOf(store)).toEqual({ enabled: false, httpsPort: 8443 })
    await https.setValue('443')
    expect(store.dirty).toBe(false)

    await wrapper.get('#proxy-http3').setValue(true)
    expect(proxyOf(store).http3).toBe(true)
    await wrapper.get('#proxy-http3').setValue(false)
    expect(store.dirty).toBe(false)
  })

  // A proxy that is set up is saved with enabled false when off, so off
  // keeps the block and what is in it.
  it('switches a proxy off without losing it', async () => {
    const { wrapper, store } = page({ draft: withProxy(proxy()), saved: withProxy(proxy()) })
    const on = wrapper.get('input[aria-label="Reverse proxy enabled"]')
    await on.setValue(false)
    expect(proxyOf(store)).toEqual({ ...proxy(), enabled: false })
    await on.setValue(true)
    expect(store.dirty).toBe(false)
  })
})

/** A line of the access list. */
function line(over: DeepPartial<ProxyAccess> = {}) {
  return fixture<ProxyAccess>({
    id: 'wan',
    enabled: true,
    zone: 'wan',
    action: 'accept',
    ports: ['https'],
    source: {},
    ...over,
  })
}

/** Mounts a component with the draft of our choosing, dialogs inline. */
function withDraft(component: Component, draft: Config, props: Record<string, unknown> = {}) {
  const store = useConfigStore()
  store.draft = draft
  store.saved = structuredClone(draft)
  store.loaded = true
  const wrapper = mount(component, {
    props,
    global: {
      stubs: {
        ...stubs,
        AppDialog: { template: '<div><slot /><slot name="footer" /></div>' },
        'transition-group': false,
      },
    },
  })
  return { wrapper, store }
}

describe('ServiceTab access list', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  it('says nothing reaches the proxy until a rule accepts it', () => {
    const { wrapper } = withDraft(ServiceTab, config())
    expect(wrapper.text()).toContain('Nothing reaches the proxy until a rule accepts it.')
  })

  // Rules are read within their zone, so the table groups them by zone and
  // Move steps past the other zones' rules.
  it('lists the rules by zone and moves one among its zone', async () => {
    const draft = config({
      services: {
        proxy: proxy({
          access: [
            line({ id: 'a', description: 'first' }),
            line({ id: 'l', zone: 'lan', description: 'inside' }),
            line({
              id: 'b',
              description: 'second',
              action: 'drop',
              source: { alias: 'us', notAddresses: true },
            }),
          ],
        }),
      },
    })
    const { wrapper, store } = withDraft(ServiceTab, draft)
    const rows = () => wrapper.findAll('tbody tr').map((r) => must(r.findAll('td')[5]).text())
    expect(rows()).toEqual(['first', 'second', 'inside'])
    expect(must(wrapper.findAll('tbody tr')[1]).text()).toContain('not @us')
    await wrapper.get('button[aria-label="Move second up"]').trigger('click')
    expect(must(proxyOf(store).access).map((a) => a.id)).toEqual(['b', 'l', 'a'])
    expect(rows()).toEqual(['second', 'first', 'inside'])
    expect(wrapper.get('button[aria-label="Move inside up"]').attributes('disabled')).toBeDefined()
  })

  it('switches a rule off from its row', async () => {
    const draft = config({
      services: { proxy: proxy({ access: [line({ description: 'sites' })] }) },
    })
    const { wrapper, store } = withDraft(ServiceTab, draft)
    await wrapper.get('input[aria-label="Enable sites"]').setValue(false)
    expect(must(must(proxyOf(store).access)[0]).enabled).toBe(false)
  })
})

describe('AccessDialog', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  it('writes a rule: its zone, its ports by name, its source and its verdict', async () => {
    const draft = config({
      aliases: [{ name: 'us', type: 'geoip', entries: ['us'] }],
    })
    const { wrapper, store } = withDraft(AccessDialog, draft, { open: true, line: null })
    await flushPromises()
    // A new rule starts on the external zone, HTTPS from anywhere.
    expect(wrapper.get<HTMLInputElement>('#access-zone').element.value).toBe('wan')
    await wrapper.get('input[value="http"]').setValue(true)
    await wrapper.get('#source-mode').setValue('alias')
    await wrapper.get('#source-alias').setValue('us')
    await wrapper.get('#access-desc').setValue('Sites from the US')
    await wrapper.get('form').trigger('submit')
    const saved = must(must(proxyOf(store).access)[0])
    expect(saved).toMatchObject({
      enabled: true,
      zone: 'wan',
      ports: ['http', 'https'],
      source: { alias: 'us' },
      action: 'accept',
      description: 'Sites from the US',
    })
    expect(saved.id).toMatch(/^access-/)
  })

  it('says HTTP alone reaches a site as a redirect', async () => {
    const { wrapper } = withDraft(AccessDialog, config(), {
      open: true,
      line: line({ ports: ['http'] }),
    })
    await flushPromises()
    expect(wrapper.text()).toContain('Sites send HTTP to HTTPS unless they serve plain HTTP.')
    await wrapper.get('input[value="https"]').setValue(true)
    expect(wrapper.text()).not.toContain('Sites send HTTP to HTTPS')
  })
})

describe('Allow from', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  // A hosts alias with its entries written in it may stand beside the
  // prefixes; a fetched one stays in the text, where the check refuses it.
  it('offers the small aliases and keeps the rest as typed', async () => {
    const site = {
      id: 'shop',
      enabled: true,
      hosts: ['shop.example.com'],
      pool: 'web',
      allowFrom: ['office', '192.168.0.0/16', 'us'],
    }
    const draft = config({
      aliases: [
        { name: 'office', type: 'hosts', entries: ['198.51.100.0/24'] },
        { name: 'feed', type: 'hosts', entries: ['https://example.com/list'] },
        { name: 'us', type: 'geoip', entries: ['us'] },
      ],
      services: { proxy: proxy({ sites: [site] }) },
    })
    const { wrapper, store } = withDraft(SiteDialog, draft, { open: true, site })
    await flushPromises()
    expect(wrapper.get<HTMLInputElement>('#site-allow').element.value).toBe('192.168.0.0/16\nus')
    const offered = wrapper.findAll('label').filter((l) => ['office', 'feed'].includes(l.text()))
    expect(offered.map((l) => l.text())).toEqual(['office'])
    expect(must(offered[0]).get('input').element.checked).toBe(true)
    await wrapper.get('#site-allow').setValue('192.168.0.0/16')
    await wrapper.get('form').trigger('submit')
    expect(must(must(proxyOf(store).sites)[0]).allowFrom).toEqual(['192.168.0.0/16', 'office'])
  })
})

// Delete stays in its place and is off; the Used by column says why.
describe('PoolsTab', () => {
  beforeEach(() => setActivePinia(createPinia()))

  it('refuses to delete a pool a site or a path sends to', async () => {
    useAuthStore().user = { username: 'admin', role: 'admin' } as Session
    const pools = [
      { id: 'web', upstreams: [{ address: '192.168.1.20:80' }] },
      { id: 'media', upstreams: [{ address: '192.168.1.30:80' }] },
      { id: 'spare', upstreams: [{ address: '192.168.1.40:80' }] },
    ]
    const sites = [
      {
        id: 'shop',
        enabled: true,
        hosts: ['shop.example.com'],
        pool: 'web',
        paths: [{ prefix: '/media', pool: 'media' }],
      },
    ]
    useConfigStore().replaceDraft(config({ services: { proxy: proxy({ pools, sites }) } }))
    const wrapper = mount(PoolsTab, { global: { stubs: { RouterLink: true } } })
    await flushPromises()

    const rows = wrapper.findAll('tbody tr')
    expect(rows.map((tr) => tr.get('td[data-label="Used by"]').text())).toEqual([
      'site shop',
      'site shop path /media',
      '—',
    ])
    const deletes = rows.map((tr) => tr.findAll('button').find((b) => b.text() === 'Delete'))
    expect(deletes.map((b) => must(b).element.disabled)).toEqual([true, true, false])
  })
})

// Save on an item nobody touched leaves the draft as it was.
describe('Untouched save', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  // An API-made config carries these, and the store adds them if missing.
  const services = (over: DeepPartial<Proxy>) => ({
    dhcp: { enabled: false },
    dns: { enabled: false },
    proxy: proxy(over),
  })

  it('keeps a paranoia level the profile spells out', async () => {
    const profile = { id: 'watch', paranoia: 1 }
    const draft = config({ services: services({ wafProfiles: [profile] }) })
    const { wrapper, store } = withDraft(ProfileDialog, draft, { open: true, profile })
    await flushPromises()
    expect(wrapper.get<HTMLInputElement>('#waf-paranoia').element.value).toBe('1')
    await wrapper.get('form').trigger('submit')
    expect(store.dirty).toBe(false)
  })

  it('writes a paranoia level the user picks', async () => {
    const profile = { id: 'watch' }
    const draft = config({ services: services({ wafProfiles: [profile] }) })
    const { wrapper, store } = withDraft(ProfileDialog, draft, { open: true, profile })
    await flushPromises()
    await wrapper.get('#waf-paranoia').setValue('3')
    await wrapper.get('form').trigger('submit')
    expect(store.dirty).toBe(true)
    expect(must(store.proxy.wafProfiles)[0]).toEqual({ id: 'watch', paranoia: 3 })
  })

  it('keeps a detect mode the profile spells out', async () => {
    const profile = { id: 'watch', mode: 'detect' }
    const draft = config({ services: services({ wafProfiles: [profile] }) })
    const { wrapper, store } = withDraft(ProfileDialog, draft, { open: true, profile })
    await flushPromises()
    expect(
      wrapper.get<HTMLInputElement>('input[type="radio"][value="detect"]').element.checked,
    ).toBe(true)
    await wrapper.get('form').trigger('submit')
    expect(store.dirty).toBe(false)
  })

  it('writes block when the user picks it', async () => {
    const profile = { id: 'watch', mode: 'detect' }
    const draft = config({ services: services({ wafProfiles: [profile] }) })
    const { wrapper, store } = withDraft(ProfileDialog, draft, { open: true, profile })
    await flushPromises()
    await wrapper.get('input[type="radio"][value="block"]').setValue(true)
    await wrapper.get('form').trigger('submit')
    expect(store.dirty).toBe(true)
    expect(must(store.proxy.wafProfiles)[0]).toEqual({ id: 'watch', mode: 'block' })
  })

  const LIMITS = {
    maxCookies: 300,
    maxParts: 50,
    maxNameDepth: 8,
    maxNameLength: 512,
    refuseMultipart: true,
  }
  const LIMIT_FIELDS = {
    maxCookies: '#waf-cookies',
    maxParts: '#waf-parts',
    maxNameDepth: '#waf-depth',
    maxNameLength: '#waf-name-length',
  } as const

  async function openProfile(profile: WAFProfile) {
    const draft = config({ services: services({ wafProfiles: [profile] }) })
    const opened = withDraft(ProfileDialog, draft, { open: true, profile })
    await flushPromises()
    return opened
  }

  it('saves a profile without request limits as it was', async () => {
    const { wrapper, store } = await openProfile({ id: 'watch' })
    for (const sel of Object.values(LIMIT_FIELDS)) {
      expect(wrapper.get<HTMLInputElement>(sel).element.value).toBe('')
    }
    expect(wrapper.get<HTMLInputElement>('#waf-refuse-multipart').element.checked).toBe(false)
    await wrapper.get('form').trigger('submit')
    expect(store.dirty).toBe(false)
    expect(must(store.proxy.wafProfiles)[0]).toEqual({ id: 'watch' })
  })

  it('keeps the request limits a profile sets', async () => {
    const { wrapper, store } = await openProfile({ id: 'watch', ...LIMITS })
    for (const [key, sel] of Object.entries(LIMIT_FIELDS)) {
      expect(wrapper.get<HTMLInputElement>(sel).element.value).toBe(
        String(LIMITS[key as keyof typeof LIMIT_FIELDS]),
      )
    }
    expect(wrapper.get<HTMLInputElement>('#waf-refuse-multipart').element.checked).toBe(true)
    await wrapper.get('form').trigger('submit')
    expect(store.dirty).toBe(false)
  })

  it('writes the request limits the user types as numbers', async () => {
    const { wrapper, store } = await openProfile({ id: 'watch' })
    await wrapper.get('#waf-cookies').setValue('300')
    await wrapper.get('#waf-parts').setValue('50')
    await wrapper.get('#waf-depth').setValue('8')
    await wrapper.get('#waf-name-length').setValue('512')
    await wrapper.get('form').trigger('submit')
    expect(store.dirty).toBe(true)
    expect(must(store.proxy.wafProfiles)[0]).toEqual({
      id: 'watch',
      maxCookies: 300,
      maxParts: 50,
      maxNameDepth: 8,
      maxNameLength: 512,
    })
  })

  it('drops a request limit the user clears', async () => {
    const { wrapper, store } = await openProfile({ id: 'watch', ...LIMITS })
    for (const sel of Object.values(LIMIT_FIELDS)) await wrapper.get(sel).setValue('')
    await wrapper.get('form').trigger('submit')
    expect(store.dirty).toBe(true)
    expect(must(store.proxy.wafProfiles)[0]).toEqual({ id: 'watch', refuseMultipart: true })
  })

  it('refuses multipart bodies only when switched on', async () => {
    const { wrapper, store } = await openProfile({ id: 'watch' })
    await wrapper.get('#waf-refuse-multipart').setValue(true)
    await wrapper.get('form').trigger('submit')
    expect(must(store.proxy.wafProfiles)[0]).toEqual({ id: 'watch', refuseMultipart: true })
  })

  it('drops refuse multipart when switched off', async () => {
    const { wrapper, store } = await openProfile({ id: 'watch', refuseMultipart: true })
    await wrapper.get('#waf-refuse-multipart').setValue(false)
    await wrapper.get('form').trigger('submit')
    expect(store.dirty).toBe(true)
    expect(must(store.proxy.wafProfiles)[0]).toEqual({ id: 'watch' })
  })

  it('keeps the order of an access rule ports', async () => {
    const l = line({ ports: ['https', 'http'] })
    const draft = config({ services: services({ access: [l] }) })
    const { wrapper, store } = withDraft(AccessDialog, draft, { open: true, line: l })
    await flushPromises()
    expect(wrapper.get<HTMLInputElement>('input[value="http"]').element.checked).toBe(true)
    await wrapper.get('form').trigger('submit')
    expect(store.dirty).toBe(false)
  })

  it('writes access rule ports the user changes', async () => {
    const l = line({ ports: ['https', 'http'] })
    const draft = config({ services: services({ access: [l] }) })
    const { wrapper, store } = withDraft(AccessDialog, draft, { open: true, line: l })
    await flushPromises()
    await wrapper.get('input[value="http"]').setValue(false)
    await wrapper.get('form').trigger('submit')
    expect(store.dirty).toBe(true)
    expect(must(proxyOf(store).access)[0]).toMatchObject({ ports: ['https'] })
  })
})
