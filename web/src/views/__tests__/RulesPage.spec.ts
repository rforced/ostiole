import { flushPromises, mount } from '@vue/test-utils'
import type { VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { nextTick } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'

import { api } from '@/lib/api'
import { formatCount } from '@/lib/format'
import type {
  AiSettingsReply,
  Alias,
  FeedsStatus,
  Gateway,
  Interface,
  Rule,
  SystemRule,
  Zone,
} from '@/lib/types.gen'
import { useAiStore } from '@/stores/ai'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { configOf, must, sessionOf } from '@/test/fixtures'
import type { DeepPartial } from '@/test/fixtures'
import RulesPage from '@/views/firewall/RulesPage.vue'

vi.mock('@/lib/api', () => ({
  api: {
    counters: vi.fn(),
    systemRules: vi.fn(),
    aliases: { feeds: vi.fn(() => Promise.resolve([])) },
    config: { get: vi.fn(), diff: vi.fn() },
    ai: { settings: vi.fn() },
  },
  ApiError: class ApiError extends Error {},
}))

const stubs = { ConfirmButton: true, RuleDialog: true, RouterLink: true }

const config: {
  version: number
  zones: DeepPartial<Zone>[]
  interfaces: DeepPartial<Interface>[]
  rules: DeepPartial<Rule>[]
  aliases?: DeepPartial<Alias>[]
  gateways?: DeepPartial<Gateway>[]
} = {
  version: 3,
  zones: [
    { name: 'lan', antiLockout: { enabled: true } },
    { name: 'wan', external: true },
  ],
  interfaces: [
    { name: 'eth1', zone: 'lan', enabled: true },
    { name: 'eth0', zone: 'wan', enabled: true },
  ],
  rules: [
    {
      id: 'r-web',
      zone: 'lan',
      enabled: true,
      action: 'accept',
      protocol: 'tcp',
      source: {},
      destination: { self: true, ports: ['443'] },
      description: 'Web UI',
    },
  ],
}

// What the server says for this configuration: two baseline rows for every
// zone, anti-lockout on lan only, and a closing drop per zone.
const system = [
  {
    chain: 'input',
    action: 'accept',
    protocol: 'any',
    source: 'any',
    destination: 'any',
    description: 'Replies and related traffic of connections already allowed',
  },
  {
    chain: 'input',
    zones: ['lan'],
    action: 'accept',
    protocol: 'tcp',
    source: 'any',
    destination: 'this router : 443, 22',
    description: 'Anti-lockout, keeps the web UI and SSH reachable',
    keys: ['input/anti-lockout:lan'],
    setting: 'zone',
  },
  {
    chain: 'input',
    zones: ['wan'],
    action: 'drop',
    protocol: 'any',
    source: 'bogon networks',
    destination: 'any',
    description: 'Block bogon sources, set on eth0',
    log: true,
    keys: ['input/block-bogons', 'forward/block-bogons'],
    setting: 'interface',
  },
  {
    chain: 'zone_lan',
    after: true,
    zones: ['lan'],
    action: 'reject',
    protocol: 'any',
    source: 'any',
    destination: 'any',
    description: 'Everything else',
    keys: ['zone_lan/zone-default'],
    setting: 'zone',
  },
  {
    chain: 'zone_wan',
    after: true,
    zones: ['wan'],
    action: 'drop',
    protocol: 'any',
    source: 'any',
    destination: 'any',
    description: 'Everything else',
    log: true,
    keys: ['zone_wan/zone-unmatched'],
    setting: 'zone',
  },
]

async function mountPage(
  path = '/firewall/rules',
  extraStubs = {},
  cfg = config,
  openGroups = true,
) {
  vi.mocked(api.config.get).mockResolvedValue({
    config: configOf(structuredClone(cfg)),
    revision: 'r1',
  })
  await useConfigStore().load()
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/firewall/rules', component: RulesPage }],
  })
  await router.push(path)
  await router.isReady()
  const wrapper = mount(RulesPage, {
    global: { plugins: [router], stubs: { ...stubs, ...extraStubs } },
  })
  await vi.waitFor(() => expect(api.systemRules).toHaveBeenCalled())
  await flushPromises()
  if (openGroups) {
    for (const button of summaries(wrapper)) {
      if (button.attributes('aria-expanded') === 'false') await button.trigger('click')
    }
  }
  return wrapper
}

const summaries = (wrapper: VueWrapper) => wrapper.findAll('tr[data-system-summary] button')

// The body rows: the transition group is stubbed, so there is no tbody to ask.
const rowsText = (wrapper: VueWrapper) =>
  wrapper
    .findAll('tr')
    .filter((tr) => tr.find('td').exists())
    .map((tr) => tr.text())
const systemRows = (wrapper: VueWrapper) => wrapper.findAll('tr[data-system]')

describe('RulesPage system rules', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    localStorage.clear()
    vi.mocked(api.counters).mockResolvedValue({
      'input/anti-lockout:lan': { packets: 7, bytes: 700 },
      'input/block-bogons': { packets: 2, bytes: 200 },
      'forward/block-bogons': { packets: 3, bytes: 300 },
    })
    vi.mocked(api.systemRules).mockResolvedValue(system)
    vi.mocked(api.config.diff).mockResolvedValue([])
  })

  it('shows the zone rows around the operator rules, in evaluation order', async () => {
    const wrapper = await mountPage()
    const rows = rowsText(wrapper)
    expect(rows[0]).toContain('2 system rules before yours')
    expect(rows[1]).toContain('Replies and related traffic')
    expect(rows[2]).toContain('Anti-lockout')
    expect(rows[3]).toContain('Web UI')
    expect(rows[4]).toContain('1 system rule after yours')
    expect(rows.at(-1)).toContain('Everything else')
    // The wan-only row stays off the lan tab.
    expect(rows.join('\n')).not.toContain('bogon')
  })

  it('says whether unmatched traffic is rejected or dropped for the selected zone', async () => {
    const wrapper = await mountPage()
    expect(wrapper.text()).toContain('Unmatched traffic is rejected.')
    expect(
      must(systemRows(wrapper).find((tr) => tr.text().includes('Everything else'))).text(),
    ).toContain('reject')

    await wrapper.find('[aria-label="Zone"] button:last-child').trigger('click')
    await flushPromises()
    expect(wrapper.text()).toContain('Unmatched traffic is dropped.')
    expect(
      must(systemRows(wrapper).find((tr) => tr.text().includes('Everything else'))).text(),
    ).toContain('drop')

    await wrapper.find('[aria-label="Zone"] button:first-child').trigger('click')
    await flushPromises()
    useConfigStore().upsertZone({
      name: 'lan',
      antiLockout: { enabled: true },
      dropSilently: true,
    })
    await nextTick()
    expect(wrapper.text()).toContain('Unmatched traffic is dropped.')
    wrapper.unmount()

    setActivePinia(createPinia())
    vi.mocked(api.systemRules).mockResolvedValue([])
    const empty = await mountPage(
      '/firewall/rules',
      {},
      {
        version: 3,
        zones: [],
        interfaces: [],
        rules: [],
      },
    )
    expect(empty.text()).toContain('Unmatched traffic is dropped.')
  })

  it('offers no editing on a system rule, only the setting behind it', async () => {
    const wrapper = await mountPage()
    const lockout = must(systemRows(wrapper).find((tr) => tr.text().includes('Anti-lockout')))
    expect(lockout.find('input[type=checkbox]').exists()).toBe(false)
    expect(lockout.find('button').exists()).toBe(false)
    expect(lockout.find('router-link-stub').attributes('to')).toBe('/interfaces#zones')
    // The baseline has no setting, so nothing to link to.
    const replies = must(systemRows(wrapper).find((tr) => tr.text().includes('Replies')))
    expect(replies.find('router-link-stub').exists()).toBe(false)
  })

  it('links the kill switch of a blocking group to Routing', async () => {
    vi.mocked(api.systemRules).mockResolvedValue([
      ...system,
      {
        chain: 'forward',
        zones: ['lan'],
        action: 'drop',
        protocol: 'any',
        source: 'routed through vpn',
        destination: 'out eth0',
        description: "Keep a blocking group's traffic off every other WAN",
        keys: ['forward/kill-switch:vpn'],
        setting: 'routing',
      },
    ])
    const wrapper = await mountPage()
    const row = must(systemRows(wrapper).find((tr) => tr.text().includes('routed through vpn')))
    expect(row.find('router-link-stub').attributes('to')).toBe('/routing')
  })

  it('links a reply line to the Routes tab of Routing', async () => {
    vi.mocked(api.systemRules).mockResolvedValue([
      ...system,
      {
        chain: 'reply_prerouting',
        zones: ['wan'],
        action: 'continue',
        protocol: 'any',
        source: 'in on eth0',
        destination: 'any',
        description: 'Answer what comes in on eth0 out of eth0',
        keys: ['reply_prerouting/reply-back:eth0', 'reply_output/reply-back:eth0'],
        setting: 'routing',
      },
    ])
    const wrapper = await mountPage('/firewall/rules#wan')
    const row = must(systemRows(wrapper).find((tr) => tr.text().includes('in on eth0')))
    expect(row.find('router-link-stub').attributes('to')).toBe('/routing#routes')
  })

  it('sums the counters of a rule both base chains carry', async () => {
    const wrapper = await mountPage('/firewall/rules#wan')
    await vi.waitFor(() => expect(api.counters).toHaveBeenCalled())
    await nextTick()
    const bogons = must(systemRows(wrapper).find((tr) => tr.text().includes('bogon')))
    expect(bogons.text()).toContain('5')
    expect(bogons.text()).toContain('log')
    // A rule without a counter shows nothing rather than zero.
    const replies = must(systemRows(wrapper).find((tr) => tr.text().includes('Replies')))
    expect(replies.find('td.num').text()).toBe('')
  })

  it('says how many a sampled log kept when it kept fewer than it counted', async () => {
    vi.mocked(api.counters).mockResolvedValue({
      'input/block-bogons': { packets: 2, bytes: 200 },
      'forward/block-bogons': { packets: 3, bytes: 300 },
      'input/log:block-bogons': { packets: 1, bytes: 100 },
      'forward/log:block-bogons': { packets: 1, bytes: 100 },
      'r-scan': { packets: 900, bytes: 9000 },
      'log:r-scan': { packets: 40, bytes: 400 },
      'r-quiet': { packets: 12, bytes: 120 },
      'log:r-quiet': { packets: 12, bytes: 120 },
    })
    vi.mocked(api.systemRules).mockResolvedValue(
      system.map((s) =>
        s.keys?.includes('input/block-bogons')
          ? { ...s, logKeys: ['input/log:block-bogons', 'forward/log:block-bogons'] }
          : s,
      ),
    )
    const drop = (id: string): Partial<Rule> => ({
      id,
      zone: 'wan',
      enabled: true,
      action: 'drop',
      protocol: 'tcp',
      source: {},
      destination: { ports: ['23'] },
      log: true,
    })
    const wrapper = await mountPage(
      '/firewall/rules#wan',
      {},
      {
        ...config,
        rules: [...config.rules, drop('r-scan'), drop('r-quiet')],
      },
    )
    await vi.waitFor(() => expect(api.counters).toHaveBeenCalled())
    await nextTick()
    const bogons = must(systemRows(wrapper).find((tr) => tr.text().includes('bogon')))
    expect(bogons.text()).toContain('2 logged')
    const rows = rowsText(wrapper)
    expect(rows.find((t) => t.includes('900'))).toContain('40 logged')
    // A log that kept every packet has nothing to add.
    expect(rows.find((t) => t.includes('12'))).not.toContain('logged')
  })

  it('groups the thousands of a count, as the dashboard does', async () => {
    vi.mocked(api.counters).mockResolvedValue({
      'input/block-bogons': { packets: 2_000, bytes: 0 },
      'forward/block-bogons': { packets: 1_412, bytes: 0 },
      'input/log:block-bogons': { packets: 1_000, bytes: 0 },
      'forward/log:block-bogons': { packets: 1_116, bytes: 0 },
      'r-scan': { packets: 274_551, bytes: 0 },
      'log:r-scan': { packets: 61_207, bytes: 0 },
    })
    vi.mocked(api.systemRules).mockResolvedValue(
      system.map((s) =>
        s.keys?.includes('input/block-bogons')
          ? { ...s, logKeys: ['input/log:block-bogons', 'forward/log:block-bogons'] }
          : s,
      ),
    )
    const scan: Partial<Rule> = {
      id: 'r-scan',
      zone: 'wan',
      enabled: true,
      action: 'drop',
      protocol: 'tcp',
      source: {},
      destination: { ports: ['23'] },
      log: true,
    }
    const wrapper = await mountPage(
      '/firewall/rules#wan',
      {},
      { ...config, rules: [...config.rules, scan] },
    )
    await vi.waitFor(() => expect(api.counters).toHaveBeenCalled())
    await nextTick()
    const bogons = must(systemRows(wrapper).find((tr) => tr.text().includes('bogon')))
    expect(bogons.text()).toContain(formatCount(3_412))
    expect(bogons.text()).toContain(`${formatCount(2_116)} logged`)
    const scanRow = rowsText(wrapper).find((t) => t.includes(formatCount(274_551)))
    expect(scanRow).toContain(`${formatCount(61_207)} logged`)
  })

  it('opens the zone the hash names, so a reload comes back to it', async () => {
    const wrapper = await mountPage('/firewall/rules#wan')
    expect(wrapper.find('[aria-label="Zone"] [aria-pressed="true"]').text()).toBe('wan')
    expect(rowsText(wrapper).join('\n')).toContain('bogon')
    // The lan rule belongs to the other zone, and the hash is what says so.
    expect(rowsText(wrapper).join('\n')).not.toContain('Web UI')
  })

  it('falls back to the first zone for a hash no zone answers to', async () => {
    const wrapper = await mountPage('/firewall/rules#nonsense')
    expect(wrapper.find('[aria-label="Zone"] [aria-pressed="true"]').text()).toBe('lan')
  })

  it('writes the zone to the hash when you pick one', async () => {
    const wrapper = await mountPage()
    expect(wrapper.vm.$route.hash).toBe('')
    await wrapper.find('[aria-label="Zone"] button:last-child').trigger('click')
    await flushPromises()
    expect(wrapper.vm.$route.hash).toBe('#wan')
    expect(wrapper.find('[aria-label="Zone"] [aria-pressed="true"]').text()).toBe('wan')
    // Back on the default zone the URL is the plain page again.
    await wrapper.find('[aria-label="Zone"] button:first-child').trigger('click')
    await flushPromises()
    expect(wrapper.vm.$route.fullPath).toBe('/firewall/rules')
  })

  it('reads the system rules before showing any row', async () => {
    let answer: (rules: SystemRule[]) => void = () => undefined
    vi.mocked(api.systemRules).mockReturnValue(
      new Promise<SystemRule[]>((resolve) => (answer = resolve)),
    )
    const wrapper = await mountPage()
    // The lan rule is in the draft already, but on its own it would be
    // pushed down by the rows that arrive above it.
    expect(rowsText(wrapper)).toEqual(['Reading…'])
    answer(system)
    await flushPromises()
    const rows = rowsText(wrapper)
    expect(rows[0]).toContain('2 system rules before yours')
    expect(rows[1]).toContain('Web UI')
  })

  it('shows the zone rules alone when the system rules cannot be read', async () => {
    vi.mocked(api.systemRules).mockRejectedValue(new Error('the draft does not validate'))
    const wrapper = await mountPage()
    expect(rowsText(wrapper)).toEqual([expect.stringContaining('Web UI')])
  })

  it('swaps the rows at once for another zone', async () => {
    const wrapper = await mountPage('/firewall/rules', { 'transition-group': false })
    await wrapper.find('[aria-label="Zone"] button:last-child').trigger('click')
    await flushPromises()
    // No lan row is left fading out beside the wan rows, and the wan rows
    // do not fade in.
    const body = wrapper.find('tbody')
    expect(body.text()).toContain('bogon')
    expect(body.text()).not.toContain('Web UI')
    expect(
      body.findAll('tr').filter((tr) => /row-(enter|leave)/.test(tr.classes().join(' '))),
    ).toEqual([])
  })

  it('re-reads the rows for the draft after an edit settles', async () => {
    const wrapper = await mountPage()
    expect(api.systemRules).toHaveBeenCalledTimes(1)
    const store = useConfigStore()
    store.upsertZone({ name: 'lan' })
    store.upsertZone({ name: 'lan', antiLockout: { enabled: true } })
    await vi.waitFor(() => expect(api.systemRules).toHaveBeenCalledTimes(2))
    // One read for the two edits, and it was given the draft, not the saved state.
    expect(api.systemRules).toHaveBeenLastCalledWith(store.draft)
    wrapper.unmount()
  })

  it('folds each group into one row with its rule count, actions and packets', async () => {
    vi.mocked(api.systemRules).mockResolvedValue([
      ...system,
      {
        chain: 'input',
        zones: ['wan'],
        action: 'accept',
        protocol: 'udp',
        source: 'any',
        destination: 'this router : 51820',
        description: 'WireGuard peers dialling in',
        keys: ['input/service:wireguard'],
        setting: 'wireguard',
      },
    ])
    vi.mocked(api.counters).mockResolvedValue({
      'input/block-bogons': { packets: 2, bytes: 200 },
      'forward/block-bogons': { packets: 3, bytes: 300 },
      'input/service:wireguard': { packets: 1_200, bytes: 0 },
    })
    const wrapper = await mountPage('/firewall/rules#wan', {}, config, false)
    await vi.waitFor(() => expect(api.counters).toHaveBeenCalled())
    await nextTick()
    expect(systemRows(wrapper)).toHaveLength(0)
    const [before, after] = wrapper.findAll('tr[data-system-summary]')
    const beforeButton = must(before).get('button')
    expect(beforeButton.attributes('aria-expanded')).toBe('false')
    // Words a screen reader or a search can tell apart.
    expect(beforeButton.element.textContent?.replace(/\s+/g, ' ').trim()).toBe(
      '3 system rules before yours accept 2 drop 1',
    )
    expect(must(before).find('td.num').text()).toBe(formatCount(1_205))
    expect(must(after).text()).toContain('1 system rule after yours')
    // None of the group's counters has a reading, so it shows no total
    // rather than zero.
    expect(must(after).find('td.num').text()).toBe('')
  })

  it('reads a choice it cannot use as folded', async () => {
    localStorage.setItem('ostiole.rules.systemOpen', '{"before": "yes"')
    const wrapper = await mountPage('/firewall/rules', {}, config, false)
    expect(summaries(wrapper).map((b) => b.attributes('aria-expanded'))).toEqual(['false', 'false'])
    expect(systemRows(wrapper)).toHaveLength(0)
  })

  it('opens one group at a time and keeps what is open for the next visit', async () => {
    const wrapper = await mountPage('/firewall/rules', {}, config, false)
    await must(summaries(wrapper)[0]).trigger('click')
    expect(must(summaries(wrapper)[0]).attributes('aria-expanded')).toBe('true')
    expect(rowsText(wrapper).join('\n')).toContain('Anti-lockout')
    expect(rowsText(wrapper).join('\n')).not.toContain('Everything else')
    wrapper.unmount()

    // Another visit, on another zone, finds the same group open.
    const again = await mountPage('/firewall/rules#wan', {}, config, false)
    expect(rowsText(again).join('\n')).toContain('bogon')
    expect(rowsText(again).join('\n')).not.toContain('Everything else')
    await must(summaries(again)[0]).trigger('click')
    expect(systemRows(again)).toHaveLength(0)
    again.unmount()

    // Folding it again is kept too.
    const third = await mountPage('/firewall/rules', {}, config, false)
    expect(systemRows(third)).toHaveLength(0)
  })

  // A destination zone is where the rule sends traffic, so it reads in the
  // Destination column; Via keeps to the gateway.
  it('shows a destination zone as the destination and not under Via', async () => {
    const rule = (id: string, extra: DeepPartial<Rule>): DeepPartial<Rule> => ({
      id,
      zone: 'lan',
      enabled: true,
      action: 'accept',
      protocol: 'any',
      source: {},
      destination: {},
      description: id,
      ...extra,
    })
    const wrapper = await mountPage(
      '/firewall/rules',
      {},
      {
        ...config,
        rules: [
          rule('to-wan', { destZone: 'wan' }),
          rule('no-mail', {
            action: 'reject',
            protocol: 'tcp',
            destZone: 'wan',
            destination: { ports: ['25', '465-587'] },
          }),
          rule('backup-line', { gateway: 'backup' }),
        ],
      },
    )
    const cells = (id: string) =>
      must(wrapper.findAll('tr').find((tr) => tr.text().includes(id))).findAll('td')
    const destination = (id: string) => must(cells(id)[4]).text()
    const via = (id: string) => must(cells(id)[5]).text()
    expect(destination('to-wan')).toBe('zone wan')
    expect(via('to-wan')).toBe('')
    expect(destination('no-mail')).toBe('zone wan : 25, 465-587')
    expect(via('no-mail')).toBe('')
    expect(destination('backup-line')).toBe('any')
    expect(via('backup-line')).toBe('→ backup')
  })

  it('says under a rule that a list it names is not in the firewall yet', async () => {
    const rule = (id: string, extra: DeepPartial<Rule>): DeepPartial<Rule> => ({
      id,
      zone: 'lan',
      enabled: true,
      action: 'drop',
      protocol: 'any',
      source: {},
      destination: {},
      description: id,
      ...extra,
    })
    const status = (alias: string, over: Partial<FeedsStatus> = {}): FeedsStatus => ({
      alias,
      sources: [],
      entries: 10,
      known: true,
      stale: false,
      ...over,
    })
    vi.mocked(api.aliases.feeds).mockResolvedValue([
      status('ip_us', { known: false }),
      status('abuse', { notLoaded: true }),
      status('mixed', { known: false }),
      status('ports', { known: false }),
      status('fine'),
    ])
    const wrapper = await mountPage(
      '/firewall/rules',
      {},
      {
        ...config,
        aliases: [
          {
            name: 'mixed',
            type: 'hosts',
            entries: ['https://lists.example.test/a.txt', '192.0.2.1'],
          },
          { name: 'ports', type: 'ports', entries: ['https://lists.example.test/p.txt', '8443'] },
        ],
        gateways: [
          { name: 'vpn', enabled: true, interface: 'wg0', address: '192.0.2.254' },
          { name: 'parked', enabled: false, interface: 'wg0', address: '192.0.2.253' },
        ],
        rules: [
          rule('not-us', { source: { alias: 'ip_us', notAddresses: true } }),
          rule('abusers', { source: { alias: 'abuse' } }),
          rule('vpn-abroad', {
            action: 'accept',
            gateway: 'vpn',
            destination: { alias: 'ip_us', notAddresses: true },
          }),
          rule('parked-abroad', {
            action: 'accept',
            gateway: 'parked',
            destination: { alias: 'ip_us', notAddresses: true },
          }),
          rule('vpn-but-empty', {
            action: 'accept',
            gateway: 'vpn',
            source: { alias: 'abuse' },
            destination: { alias: 'ip_us', notAddresses: true },
          }),
          rule('written-hosts', { source: { alias: 'mixed' } }),
          rule('written-ports', { destination: { portAlias: 'ports' } }),
          rule('to-self', { destination: { self: true, alias: 'ip_us', notAddresses: true } }),
          rule('switched-off', { enabled: false, source: { alias: 'ip_us', notAddresses: true } }),
          rule('fine-list', { source: { alias: 'fine' } }),
        ],
      },
    )
    const row = (id: string) =>
      must(wrapper.findAll('tr').find((tr) => tr.text().includes(id))).text()
    expect(row('not-us')).toContain(
      'List ip_us is not in the firewall yet. Until it loads, this rule matches nothing.',
    )
    expect(row('abusers')).toContain('List abuse is not in the firewall yet.')
    expect(row('vpn-abroad')).toContain(
      'Until it loads, this rule accepts nothing and sends the traffic it covers through vpn.',
    )
    expect(row('parked-abroad')).toContain('Until it loads, this rule matches nothing.')
    expect(row('vpn-but-empty')).toContain(
      'Lists abuse, ip_us are not in the firewall yet. Until they load, this rule matches nothing.',
    )
    expect(row('written-hosts')).toContain(
      'Until it loads, this rule matches only the addresses written beside the URL.',
    )
    expect(row('written-ports')).toContain(
      'this rule matches only the ports written beside the URL.',
    )
    for (const id of ['to-self', 'switched-off', 'fine-list']) {
      expect(row(id)).not.toContain('not in the firewall')
    }
  })
})

const assistant = (over: Partial<AiSettingsReply> = {}): AiSettingsReply => ({
  enabled: true,
  ready: true,
  model: 'acme/model-a',
  host: 'api.example.com',
  ...over,
})

// The dialog is drawn in its own spec; here only what the page asks it for.
const explainStub = {
  ExplainDialog: {
    props: ['kind', 'target', 'open'],
    template: '<div data-explain :data-kind="kind" :data-target="target" :data-open="open" />',
  },
}
const isRuleExplain = (b: ReturnType<VueWrapper['find']>) =>
  /^(Explain rule|Checks for rule) /.test(b.attributes('aria-label') ?? '')
// The system rules keep the assistant's gate; a rule's Explain shows Ostiole's checks to everyone.
const explainButtons = (wrapper: VueWrapper) =>
  wrapper.findAll('button').filter((b) => b.text() === 'Explain' && !isRuleExplain(b))
const ruleExplainButtons = (wrapper: VueWrapper) =>
  wrapper
    .findAll('button')
    .filter((b) => ['Explain', 'Checks'].includes(b.text()) && isRuleExplain(b))

describe('RulesPage Explain', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    localStorage.clear()
    vi.mocked(api.counters).mockResolvedValue({})
    vi.mocked(api.systemRules).mockResolvedValue(system)
    vi.mocked(api.config.diff).mockResolvedValue([])
  })

  async function as(role: string, reply: AiSettingsReply) {
    useAuthStore().user = sessionOf({ username: 'u', role })
    vi.mocked(api.ai.settings).mockResolvedValue(reply)
    return mountPage('/firewall/rules', explainStub)
  }

  it('offers Explain among the actions of a rule, to an operator and an admin', async () => {
    for (const role of ['operator', 'admin']) {
      setActivePinia(createPinia())
      const wrapper = await as(role, assistant())
      const row = must(wrapper.findAll('tr').find((tr) => tr.text().includes('Web UI')))
      const actions = row.findAll('td.actions button').map((b) => b.text())
      expect(actions).toContain('Explain')
      expect(actions.indexOf('Explain')).toBeLessThan(actions.indexOf('Edit'))
      expect(row.get('button[aria-label="Explain rule r-web"]').text()).toBe('Explain')
    }
  })

  it("offers a viewer only a rule's Checks, and reads no assistant settings", async () => {
    const wrapper = await as('viewer', assistant())
    expect(explainButtons(wrapper)).toHaveLength(0)
    expect(ruleExplainButtons(wrapper).length).toBeGreaterThan(0)
    expect(wrapper.get('button[aria-label="Checks for rule r-web"]').text()).toBe('Checks')
    expect(wrapper.find('button[aria-label="Explain rule r-web"]').exists()).toBe(false)
    expect(api.ai.settings).not.toHaveBeenCalled()
  })

  it("offers only a rule's Explain while the assistant is off or not set up, or when the router has none", async () => {
    for (const reply of [
      assistant({ enabled: false, ready: false }),
      assistant({ ready: false }),
    ]) {
      setActivePinia(createPinia())
      const wrapper = await as('admin', reply)
      expect(explainButtons(wrapper)).toHaveLength(0)
      expect(ruleExplainButtons(wrapper).length).toBeGreaterThan(0)
    }
    setActivePinia(createPinia())
    useAuthStore().user = sessionOf({ username: 'u', role: 'admin' })
    vi.mocked(api.ai.settings).mockRejectedValue(new Error('the AI assistant is not available'))
    const wrapper = await mountPage('/firewall/rules', explainStub)
    expect(explainButtons(wrapper)).toHaveLength(0)
    expect(ruleExplainButtons(wrapper).length).toBeGreaterThan(0)
  })

  it('shows the system Explain when the settings arrive after the page, and drops it when the assistant is turned off', async () => {
    const wrapper = await as('admin', assistant({ enabled: false, ready: false }))
    const rules = ruleExplainButtons(wrapper).length
    expect(rules).toBeGreaterThan(0)
    expect(explainButtons(wrapper)).toHaveLength(0)
    useAiStore().settings = assistant()
    await nextTick()
    expect(explainButtons(wrapper).length).toBeGreaterThan(0)
    useAiStore().settings = assistant({ enabled: false, ready: false })
    await nextTick()
    expect(explainButtons(wrapper)).toHaveLength(0)
    expect(ruleExplainButtons(wrapper)).toHaveLength(rules)
  })

  it('opens the explanation of that rule', async () => {
    const wrapper = await as('operator', assistant())
    expect(wrapper.find('[data-explain]').exists()).toBe(false)
    await must(wrapper.find('button[aria-label="Explain rule r-web"]')).trigger('click')
    const dialog = wrapper.get('[data-explain]')
    expect(dialog.attributes()).toMatchObject({
      'data-kind': 'rule',
      'data-target': 'r-web',
      'data-open': 'true',
    })
  })

  it('offers Explain on each group of system rules, and both ask about the system rules', async () => {
    const wrapper = await as('operator', assistant())
    const rows = wrapper.findAll('tr[data-system-summary]')
    expect(rows).toHaveLength(2)
    for (const row of rows) {
      expect(row.findAll('button').map((b) => b.text())).toContain('Explain')
      expect(row.find('button[aria-label="Explain the system rules"]').text()).toBe('Explain')
    }
    await must(rows[1]?.findAll('button').find((b) => b.text() === 'Explain')).trigger('click')
    expect(wrapper.get('[data-explain]').attributes()).toMatchObject({
      'data-kind': 'system',
      'data-target': '',
      'data-open': 'true',
    })
  })

  it('leaves a group of system rules as it was for a viewer', async () => {
    const wrapper = await as('viewer', assistant())
    for (const row of wrapper.findAll('tr[data-system-summary]')) {
      expect(row.findAll('button').map((b) => b.text())).not.toContain('Explain')
    }
  })
})
