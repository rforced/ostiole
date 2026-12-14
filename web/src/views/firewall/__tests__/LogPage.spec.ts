import { flushPromises, mount } from '@vue/test-utils'
import type { VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { api, type Session } from '@/lib/api'
import { fwlogValues } from '@/lib/fwlog'
import { LAND_MS, SETTLE_MS } from '@/lib/log'
import type { AiSettingsReply, Config, FwlogEntry, Services } from '@/lib/types.gen'
import { matches } from '@/lib/search'
import { draftOf, fixture, must, type DeepPartial } from '@/test/fixtures'
import { useAiStore } from '@/stores/ai'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { useConfirmStore } from '@/stores/confirm'
import LogPage from '@/views/firewall/LogPage.vue'

vi.mock('@/lib/api', () => ({
  ApiError: class ApiError extends Error {},
  api: {
    ai: {
      settings: vi.fn(() =>
        Promise.resolve({ enabled: false, ready: false, model: '', host: '', logsReady: false }),
      ),
      explain: vi.fn(),
      explainPreview: vi.fn(),
    },
    log: { entries: vi.fn(), clear: vi.fn() },
    systemStats: vi.fn(() => Promise.resolve({ memTotal: 0 })),
    logFiles: vi.fn(() => Promise.resolve({ enabled: false, logs: [] })),
    logLimits: vi.fn(() => Promise.resolve({ memTotal: 0, ceilings: {} })),
  },
}))

/** The stream the page opens; a test sends through the last one. */
let source: FakeSource | null = null
class FakeSource {
  onmessage: (e: { data: string }) => void = () => undefined
  constructor() {
    source = this
  }
  close() {}
}
const send = (e: object) => must(source).onmessage({ data: JSON.stringify(e) })

let seq = 0
function entry(over: DeepPartial<FwlogEntry> = {}) {
  return fixture<FwlogEntry>({
    seq: ++seq,
    time: '2026-09-19T12:00:00Z',
    kind: 'rule',
    proto: 'tcp',
    src: '10.0.0.5',
    dst: '10.0.0.1',
    length: 60,
    ...over,
  })
}

/** Body rows; the test renderer stubs the transition group that wraps them. */
const rows = (w: VueWrapper) => w.findAll('tr').filter((r) => r.find('td').exists())
const matched = (w: VueWrapper) => rows(w).map((r) => must(r.findAll('td')[2]).text())

/**
 * A router holding these packets, newest first: it narrows and searches
 * the way the Go side does, which internal/fwlog tests against the same
 * values.
 */
function serve(held: FwlogEntry[], explainFrom?: number) {
  vi.mocked(api.log.entries).mockImplementation((query: object = {}) => {
    const params: Record<string, unknown> = { ...query }
    const q = typeof params.q === 'string' ? params.q : ''
    const shown = held.filter((e) => {
      if (params.show && e.action) {
        if (params.show === 'blocked' ? e.action === 'accept' : e.action !== 'accept') return false
      }
      return matches(q, fwlogValues(e))
    })
    return Promise.resolve({
      entries: shown,
      more: false,
      held: held.length,
      oldest: held.at(-1)?.time,
      explainFrom: explainFrom ?? held.at(-1)?.seq ?? 0,
    })
  })
}

async function open(held: FwlogEntry[]) {
  serve(held)
  const w = mount(LogPage)
  await flushPromises()
  return w
}

describe('LogPage', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    vi.stubGlobal('EventSource', FakeSource)
    const store = useConfigStore()
    const draft = {
      system: { management: { webPort: 9443, sshPort: 22 } },
      services: {},
    } as Config
    store.draft = draft
    store.saved = structuredClone(draft)
  })

  const log = [
    entry({ ruleId: 'allow-web', action: 'accept', src: '1' }),
    entry({ ruleId: 'block-iot', action: 'drop', src: '2' }),
    entry({ ruleId: 'no-smb', action: 'reject', src: '3' }),
    entry({ kind: 'zone-drop', zone: 'guest', action: 'drop', src: '4' }),
  ]

  it('opens on everything, whatever happened to it', async () => {
    const w = await open(log)
    expect(matched(w)).toEqual(['allow-web', 'block-iot', 'no-smb', 'guest default'])
  })

  it('narrows to the refusals, or to what was let through', async () => {
    const w = await open(log)
    await w.get('select').setValue('blocked')
    await flushPromises()
    expect(api.log.entries).toHaveBeenLastCalledWith(
      { show: 'blocked', limit: 200 },
      expect.any(AbortSignal),
    )
    expect(matched(w)).toEqual(['block-iot', 'no-smb', 'guest default'])
    await w.get('select').setValue('allowed')
    await flushPromises()
    expect(matched(w)).toEqual(['allow-web'])
  })

  // The firewall refuses encrypted DNS and holds a scanner in rules of its
  // own, which the zone's log-drops setting now reaches.
  it('names the drops the firewall makes on its own account', async () => {
    const w = await open([
      entry({ kind: 'block-doh', action: 'reject', src: '1' }),
      entry({ kind: 'protect-scanner', action: 'drop', src: '2' }),
      entry({ kind: 'protect-synflood', action: 'drop', src: '3' }),
    ])
    expect(matched(w)).toEqual(['DNS over HTTPS', 'port scan', 'connection flood'])
  })

  // Green for a rule match would read as "allowed" on a rule that drops,
  // so the colour follows the verdict instead.
  it('colours the row by what happened, not by what matched', async () => {
    const w = await open(log)
    const badge = (i: number) => must(must(rows(w)[i]).findAll('td')[1]).get('span')
    expect(badge(0).text()).toBe('accept')
    expect(badge(0).classes()).toContain('badge-ok')
    expect(badge(1).classes()).toContain('badge-bad')
    expect(badge(2).classes()).toContain('badge-warn')
  })

  // A line of the proxy's access list is named as its page names it, and
  // follows a rename there.
  it('names a proxy access rule by its description', async () => {
    const store = useConfigStore()
    draftOf(store).services = {
      proxy: { access: [{ id: 'access-x1', description: 'Sites from home' }] },
    } as Services
    const w = await open([
      entry({ kind: 'proxy', ruleId: 'access-x1', action: 'accept', src: '1' }),
      entry({ kind: 'proxy', ruleId: 'gone', action: 'drop', src: '2' }),
    ])
    expect(matched(w)).toEqual(['proxy: Sites from home', 'proxy: gone'])
    must(must(must(must(draftOf(store).services).proxy).access)[0]).description =
      'Sites from the office'
    await flushPromises()
    expect(matched(w)[0]).toBe('proxy: Sites from the office')
  })

  it('names the source guards', async () => {
    const w = await open([entry({ kind: 'block-private', action: 'drop' })])
    expect(matched(w)).toEqual(['private source'])
  })

  // A ruleset written before the verdict went into the prefix says nothing
  // about it. Hiding those rows would empty the page on a router that has
  // not applied since the upgrade.
  it('keeps a packet whose verdict was never recorded, whichever view is on', async () => {
    const w = await open([entry({ ruleId: 'old-rule' })])
    expect(matched(w)).toEqual(['old-rule'])
    expect(must(must(rows(w)[0]).findAll('td')[1]).text()).toBe('unknown')
    await w.get('select').setValue('allowed')
    expect(matched(w)).toEqual(['old-rule'])
  })

  // The router searches, once typing rests, within the chosen view: a
  // text match outside it still does not drag it in.
  it('narrows the chosen view further with the search', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    try {
      const w = await open(log)
      await w.get('input[type=search]').setValue('no-smb')
      vi.advanceTimersByTime(SETTLE_MS)
      await flushPromises()
      expect(api.log.entries).toHaveBeenLastCalledWith(
        { limit: 200, q: 'no-smb' },
        expect.any(AbortSignal),
      )
      expect(matched(w)).toEqual(['no-smb'])
      await w.get('select').setValue('blocked')
      await w.get('input[type=search]').setValue('allow-web')
      vi.advanceTimersByTime(SETTLE_MS)
      await flushPromises()
      expect(must(rows(w)[0]).text()).toContain('Nothing matches "allow-web"')
    } finally {
      vi.useRealTimers()
    }
  })

  it('says what the log holds', async () => {
    const w = await open(log)
    expect(w.text()).toMatch(/4 entries back to .+\. Kept in memory/)
  })

  // Older packets are read from the table's foot, and reading them is
  // reading history: Live stops.
  it('reads older packets from its foot', async () => {
    const page = Array.from({ length: 200 }, (_, i) => entry({ ruleId: `r${i}`, action: 'accept' }))
    vi.mocked(api.log.entries).mockResolvedValueOnce({
      entries: page,
      more: true,
      next: 3,
      held: 204,
      explainFrom: 1,
    })
    const w = mount(LogPage)
    await flushPromises()
    serve(log)
    await must(w.findAll('button').find((b) => b.text() === 'Load more')).trigger('click')
    await flushPromises()
    expect(api.log.entries).toHaveBeenLastCalledWith(
      { limit: 200, before: 3 },
      expect.any(AbortSignal),
    )
    expect(matched(w).slice(200)).toEqual(['allow-web', 'block-iot', 'no-smb', 'guest default'])
    expect(w.text()).toContain('Start of the log.')
    const live = must(w.findAll('button').find((b) => b.text() === 'Live'))
    expect(live.attributes('aria-pressed')).toBe('false')
  })

  // Clear empties the router's log, its files included, not only the
  // page, and asks first. Only an admin clears.
  it('clears the router’s log on Clear, once asked', async () => {
    useAuthStore().user = { username: 'root', role: 'admin' } as Session
    const held = [...log]
    const w = await open(held)
    vi.mocked(api.log.clear).mockImplementation(() => {
      held.splice(0)
      return Promise.resolve({ cleared: true })
    })
    const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
    await must(w.findAll('button').find((b) => b.text() === 'Clear')).trigger('click')
    await flushPromises()
    expect(ask).toHaveBeenCalledWith(
      expect.objectContaining({ question: 'Clear the firewall log?' }),
    )
    expect(api.log.clear).toHaveBeenCalled()
    expect(must(rows(w)[0]).text()).toContain('No packets.')
  })

  // A restart empties it unless the logs go to files as well.
  it('says a restart empties it only while there are no files', async () => {
    let w = await open(log)
    expect(w.text()).toContain('Kept in memory, so a restart empties it.')
    must(useConfigStore().saved).system.logging = { files: { enabled: true } }
    w = await open(log)
    expect(w.text()).not.toContain('a restart empties it')
    expect(w.text()).toContain('Older ones are read from the files.')
  })

  // Off holds what arrives, so nothing is missed; on shows it.
  it('holds new packets while Live is off', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    try {
      const w = await open(log)
      send(entry({ ruleId: 'first', action: 'accept' }))
      vi.advanceTimersByTime(LAND_MS)
      await flushPromises()
      expect(matched(w)[0]).toBe('first')

      const live = must(w.findAll('button').find((b) => b.text() === 'Live'))
      expect(live.attributes('aria-pressed')).toBe('true')
      await live.trigger('click')
      send(entry({ ruleId: 'held', action: 'accept' }))
      vi.advanceTimersByTime(LAND_MS)
      await flushPromises()
      expect(matched(w)).not.toContain('held')

      await live.trigger('click')
      expect(matched(w)[0]).toBe('held')
    } finally {
      vi.useRealTimers()
    }
  })
})

describe('LogPage settings', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    vi.stubGlobal('EventSource', FakeSource)
  })

  // The log's own settings sit on its page, and leave the draft as saved
  // when put back.
  it('keeps the entries and dropped packets in the draft', async () => {
    const store = useConfigStore()
    const draft = {
      system: { management: { webPort: 9443, sshPort: 22 } },
      services: {},
    } as Config
    store.draft = draft
    store.saved = structuredClone(draft)
    const w = await open([])
    expect(w.text()).toContain('50,000 is the default. In memory, about 17.5 MB when full.')
    await w.get('#firewall-entries').setValue('200000')
    const drops = must(
      w
        .findAll('input[type=checkbox]')
        .find((i) => i.element.closest('label, div')?.textContent?.includes('Log dropped packets')),
    )
    await drops.setValue(true)
    expect(draftOf(store).system.management).toMatchObject({
      firewallLog: { entries: 200000 },
      logDefaultDrops: true,
    })
    await w.get('#firewall-entries').setValue('')
    await drops.setValue(false)
    expect(store.dirty).toBe(false)
  })
})

describe('LogPage AI explain button', () => {
  const explainDialogStub = {
    name: 'ExplainDialog',
    props: ['open', 'kind', 'target', 'log'],
    template:
      '<div data-stub="explain-dialog" :data-open="String(open)" :data-kind="kind" :data-seq="String(log?.seq ?? \'\')" :data-time="log?.time ?? \'\'"><slot name="facts" /></div>',
  }

  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    vi.stubGlobal('EventSource', FakeSource)
    const store = useConfigStore()
    const draft = {
      system: { management: { webPort: 9443, sshPort: 22 } },
      services: {},
    } as Config
    store.draft = draft
    store.saved = structuredClone(draft)
  })

  it('adds the button to already-rendered rows once AI settings arrive, and opens ExplainDialog with row facts', async () => {
    useAuthStore().user = { username: 'op', role: 'operator' } as Session
    let resolveSettings!: (s: AiSettingsReply) => void
    vi.mocked(api.ai.settings).mockReturnValueOnce(
      new Promise<AiSettingsReply>((res) => {
        resolveSettings = res
      }),
    )

    const dropRow = entry({
      seq: 20,
      time: '2026-12-12T14:30:00Z',
      kind: 'rule',
      ruleId: 'block-iot',
      action: 'drop',
      in: 'eth1',
      family: 'ipv4',
      proto: 'tcp',
      src: '198.51.100.20',
      dst: '203.0.113.10',
      dstPort: 443,
    })
    const rejectRow = entry({
      seq: 18,
      time: '2026-12-12T14:29:00Z',
      kind: 'block-doh',
      action: 'reject',
      family: 'ipv4',
      src: '198.51.100.20',
      dst: '203.0.113.53',
    })
    const acceptRow = entry({ seq: 16, kind: 'rule', ruleId: 'allow-web', action: 'accept' })
    const otherRow = entry({ seq: 15, kind: 'other', action: 'drop' })
    const oldDropRow = entry({ seq: 5, kind: 'rule', ruleId: 'old-drop', action: 'drop' })
    serve([dropRow, rejectRow, acceptRow, otherRow, oldDropRow], 10)

    const w = mount(LogPage, { global: { stubs: { ExplainDialog: explainDialogStub } } })
    await flushPromises()
    // Rows are already on screen, before AI settings return -> no buttons yet.
    expect(rows(w)).toHaveLength(5)
    expect(w.findAll('[data-explain-log]')).toHaveLength(0)

    // Settings land after the rows -> v-memo re-renders rows and shows the button on eligible rows only.
    resolveSettings({
      enabled: true,
      ready: true,
      logsReady: true,
      model: 'acme/model-a',
      host: 'api.example.com',
    })
    await flushPromises()
    const btns = w.findAll('[data-explain-log]')
    expect(btns).toHaveLength(2)
    expect(must(btns[0]).text()).toBe('Why was this blocked')
    expect(must(rows(w)[0]).find('[data-explain-log]').exists()).toBe(true)
    expect(must(rows(w)[1]).find('[data-explain-log]').exists()).toBe(true)
    expect(must(rows(w)[2]).find('[data-explain-log]').exists()).toBe(false)
    expect(must(rows(w)[3]).find('[data-explain-log]').exists()).toBe(false)
    expect(must(rows(w)[4]).find('[data-explain-log]').exists()).toBe(false)

    await must(btns[0]).trigger('click')
    const dialog = w.get('[data-stub="explain-dialog"]')
    expect(dialog.attributes('data-open')).toBe('true')
    expect(dialog.attributes('data-kind')).toBe('log')
    expect(dialog.attributes('data-seq')).toBe('20')
    expect(dialog.attributes('data-time')).toBe('2026-12-12T14:30:00Z')
    expect(dialog.get('[data-log-fact]').text()).toContain('block-iot')
    expect(dialog.get('[data-log-fact]').text()).toContain('203.0.113.10:443')
  })

  it('updates explainFrom from loadMore and hides buttons on rows that fell below it', async () => {
    useAuthStore().user = { username: 'admin', role: 'admin' } as Session
    useAiStore().settings = {
      enabled: true,
      ready: true,
      logsReady: true,
      model: 'acme/model-a',
      host: 'api.example.com',
    }
    vi.mocked(api.log.entries)
      .mockResolvedValueOnce({
        entries: [
          entry({ seq: 30, kind: 'rule', ruleId: 'new-drop', action: 'drop' }),
          entry({ seq: 15, kind: 'rule', ruleId: 'mid-drop', action: 'drop' }),
        ],
        more: true,
        next: 15,
        held: 20,
        explainFrom: 10,
      })
      .mockResolvedValueOnce({
        entries: [entry({ seq: 8, kind: 'rule', ruleId: 'file-drop', action: 'drop' })],
        more: false,
        held: 20,
        explainFrom: 20,
      })

    const w = mount(LogPage, { global: { stubs: { ExplainDialog: explainDialogStub } } })
    await flushPromises()
    expect(w.findAll('[data-explain-log]')).toHaveLength(2)

    await must(w.findAll('button').find((b) => b.text() === 'Load more')).trigger('click')
    await flushPromises()
    // explainFrom moved to 20: only seq 30 keeps the button; seq 15 and seq 8 lose it.
    expect(w.findAll('[data-explain-log]')).toHaveLength(1)
    expect(must(rows(w)[0]).find('[data-explain-log]').exists()).toBe(true)
    expect(must(rows(w)[1]).find('[data-explain-log]').exists()).toBe(false)
    expect(must(rows(w)[2]).find('[data-explain-log]').exists()).toBe(false)
  })

  it('hides the button for viewers and when the log switch is off', async () => {
    const dropRow = entry({ seq: 20, kind: 'rule', ruleId: 'block-iot', action: 'drop' })
    serve([dropRow], 1)

    // Viewer: never loads AI settings and sees no button.
    useAuthStore().user = { username: 'eyes', role: 'viewer' } as Session
    const viewer = mount(LogPage, { global: { stubs: { ExplainDialog: explainDialogStub } } })
    await flushPromises()
    expect(viewer.findAll('[data-explain-log]')).toHaveLength(0)
    expect(api.ai.settings).not.toHaveBeenCalled()

    // Operator with assistant on but sendLogs off -> logsReady false -> no button.
    setActivePinia(createPinia())
    const cfgStore = useConfigStore()
    const draft = {
      system: { management: { webPort: 9443, sshPort: 22 } },
      services: {},
    } as Config
    cfgStore.draft = draft
    cfgStore.saved = structuredClone(draft)
    useAuthStore().user = { username: 'op', role: 'operator' } as Session
    useAiStore().settings = {
      enabled: true,
      ready: true,
      logsReady: false,
      model: 'acme/model-a',
      host: 'api.example.com',
    }
    const off = mount(LogPage, { global: { stubs: { ExplainDialog: explainDialogStub } } })
    await flushPromises()
    expect(off.findAll('[data-explain-log]')).toHaveLength(0)
  })

  it('shows the button on streamed drop rows arriving after Clear or on an empty ring', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    try {
      useAuthStore().user = { username: 'admin', role: 'admin' } as Session
      useAiStore().settings = {
        enabled: true,
        ready: true,
        logsReady: true,
        model: 'acme/model-a',
        host: 'api.example.com',
      }
      // Initial empty ring (explainFrom = 1), then Clear returning Newest()+1 = 10.
      vi.mocked(api.log.entries)
        .mockResolvedValueOnce({ entries: [], more: false, held: 0, explainFrom: 1 })
        .mockResolvedValueOnce({ entries: [], more: false, held: 0, explainFrom: 10 })
      vi.mocked(api.log.clear).mockResolvedValue({ cleared: true })
      vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)

      const w = mount(LogPage, { global: { stubs: { ExplainDialog: explainDialogStub } } })
      await flushPromises()
      send(entry({ seq: 1, kind: 'rule', ruleId: 'first-drop', action: 'drop' }))
      vi.advanceTimersByTime(LAND_MS)
      await flushPromises()
      expect(w.findAll('[data-explain-log]')).toHaveLength(1)

      await must(w.findAll('button').find((b) => b.text() === 'Clear')).trigger('click')
      await flushPromises()
      expect(w.findAll('[data-explain-log]')).toHaveLength(0)

      send(entry({ seq: 10, kind: 'rule', ruleId: 'after-clear', action: 'drop' }))
      vi.advanceTimersByTime(LAND_MS)
      await flushPromises()
      expect(w.findAll('[data-explain-log]')).toHaveLength(1)
      expect(must(rows(w)[0]).text()).toContain('after-clear')
    } finally {
      vi.useRealTimers()
    }
  })
})
