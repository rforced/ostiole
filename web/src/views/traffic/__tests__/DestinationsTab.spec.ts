import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { api } from '@/lib/api'
import { SETTLE_MS } from '@/lib/log'
import type { ServerTrafficDestinations, Traffic, TrafficDevices } from '@/lib/types.gen'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { useConfirmStore } from '@/stores/confirm'
import DestinationsTab from '@/views/traffic/DestinationsTab.vue'
import { configOf, draftOf, fixture, must, sessionOf } from '@/test/fixtures'

vi.mock('@/lib/api', () => ({
  api: {
    traffic: { destinations: vi.fn(), devices: vi.fn(), clearDestinations: vi.fn() },
    systemStats: vi.fn(() => Promise.resolve({ memTotal: 0 })),
    logFiles: vi.fn(() => Promise.resolve({ enabled: false, logs: [] })),
    logLimits: vi.fn(() => Promise.resolve({ memTotal: 0, ceilings: {} })),
  },
}))

class FakeSource {
  static CLOSED = 2
  static last: FakeSource | null = null
  onmessage: ((m: { data: string }) => void) | null = null
  onopen: (() => void) | null = null
  constructor() {
    FakeSource.last = this
  }
  close() {}
}

const rows = [
  {
    device: 'a8:bb:cc:00:00:05',
    deviceName: 'laptop',
    destination: 'example.com',
    address: '93.184.215.14',
    protocol: 'tcp',
    port: 443,
    service: 'HTTPS',
    down: 3_000_000,
    up: 20_000,
    connections: 12,
    lastSeen: '2026-09-27T12:00:00Z',
  },
  {
    device: 'router',
    destination: '9.9.9.9',
    address: '9.9.9.9',
    protocol: 'udp',
    port: 5353,
    down: 100,
    up: 100,
    connections: 1,
    lastSeen: '2026-09-27T12:00:00Z',
  },
]

type Ask = { window?: string; offset?: number }

/** The order the page opens in. */
const busiest = { sort: 'total', dir: 'desc' }

const other = { ...rows[0]!, destination: 'other.example', address: '', port: 80 }

async function open({
  traffic = { devices: true, destinations: { enabled: true } },
  enabled = true,
  role = 'admin',
  page = {},
  pending,
}: {
  traffic?: Traffic | null
  enabled?: boolean
  role?: string
  page?: Partial<ServerTrafficDestinations>
  /** A first read that has not landed. */
  pending?: Promise<ServerTrafficDestinations>
} = {}) {
  useAuthStore().user = sessionOf({ username: role, role })
  const config = useConfigStore()
  config.replaceDraft(
    configOf({
      version: 11,
      zones: [],
      interfaces: [],
      rules: [],
      system: {},
      ...(traffic ? { traffic } : {}),
    }),
  )
  config.markSaved()
  vi.mocked(api.traffic.destinations).mockResolvedValue({
    window: '24h',
    sort: 'total',
    dir: 'desc',
    enabled,
    entries: enabled ? rows : [],
    more: false,
    held: 40,
    oldest: '2026-09-27T09:00:00Z',
    geo: { enabled: false },
    ...page,
  })
  if (pending) vi.mocked(api.traffic.destinations).mockReturnValue(pending)
  vi.mocked(api.traffic.devices).mockResolvedValue(
    fixture<TrafficDevices>({ devices: [{ id: 'a8:bb:cc:00:00:05', name: 'laptop' }] }),
  )
  const w = mount(DestinationsTab)
  await flushPromises()
  return { w, config }
}

describe('DestinationsTab', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    vi.stubGlobal('EventSource', FakeSource)
  })
  afterEach(() => vi.useRealTimers())

  // The switch needs counting per device, and the card says so while it
  // is off.
  it('offers the switch only with devices counted', async () => {
    let { w } = await open({ traffic: null, enabled: false })
    const toggle = w.get('#destinations-enabled')
    expect(toggle.attributes('role')).toBe('switch')
    expect(toggle.attributes('aria-label')).toBe('Recording enabled')
    expect(toggle.attributes('disabled')).toBeDefined()
    expect(w.text()).toContain('Needs counting under Traffic › Usage › Devices.')
    expect(w.text()).not.toContain('Off.')
    const reopened = await open({ traffic: { devices: true }, enabled: false })
    w = reopened.w
    const config = reopened.config
    expect(w.text()).toContain('Off.')
    expect(w.text()).toContain(
      'Kept in memory on this router only. Switching it off, or a restart, clears it.',
    )
    expect(w.text()).not.toContain('Apply the draft to start it.')
    await w.get('#destinations-enabled').setValue(true)
    expect(draftOf(config).traffic).toEqual({ devices: true, destinations: { enabled: true } })
    expect(w.text()).toContain('Apply the draft to start it.')
    await w.get('#destinations-entries').setValue('50000')
    expect(draftOf(config).traffic?.destinations).toEqual({ enabled: true, entries: 50000 })
    await w.get('#destinations-entries').setValue('')
    await w.get('#destinations-enabled').setValue(false)
    expect(config.dirty).toBe(false)
  })

  it('ranks what each device talked to, with its service and counts', async () => {
    const { w } = await open()
    const body = w.findAll('tbody tr')
    expect(body).toHaveLength(2)
    expect(must(body[0]).text()).toContain('example.com')
    expect(must(body[0]).text()).toContain('93.184.215.14')
    expect(must(body[0]).text()).toContain('laptop')
    expect(must(body[0]).text()).toContain('HTTPS')
    expect(must(body[0]).text()).toContain('3.0 MB')
    expect(must(body[0]).text()).toContain('12')
    expect(must(body[1]).text()).toContain('This router')
    expect(must(body[1]).text()).toContain('5353/udp')
    expect(w.text()).toContain('40 entries back to')
  })

  // The window, the device and the words are asked of the router.
  it('asks the router for the window, the device and a search', async () => {
    const { w } = await open()
    expect(api.traffic.destinations).toHaveBeenLastCalledWith({ window: '24h', ...busiest })
    await w.get('select[aria-label="Window"]').setValue('7d')
    await w.get('select[aria-label="Device"]').setValue('a8:bb:cc:00:00:05')
    await flushPromises()
    expect(api.traffic.destinations).toHaveBeenLastCalledWith({
      window: '7d',
      ...busiest,
      device: 'a8:bb:cc:00:00:05',
    })
    // With one device chosen, its column goes.
    expect(w.get('thead').text()).not.toContain('Device')
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
    await w.get('input[type="search"]').setValue('example')
    vi.advanceTimersByTime(SETTLE_MS)
    await flushPromises()
    expect(api.traffic.destinations).toHaveBeenLastCalledWith({
      window: '7d',
      ...busiest,
      device: 'a8:bb:cc:00:00:05',
      q: 'example',
    })
  })

  // A page asked for before the filters changed belongs to the old list.
  it('drops a page that was asked before the filters changed', async () => {
    const { w } = await open()
    const first: ServerTrafficDestinations = {
      window: '24h',
      sort: 'total',
      dir: 'desc',
      geo: { enabled: false },
      enabled: true,
      entries: rows,
      more: true,
      next: 2,
      held: 40,
    }
    const fresh = {
      ...first,
      window: '7d',
      entries: [other],
      more: false,
      next: undefined,
    }
    let land: (v: ServerTrafficDestinations) => void = () => {}
    vi.mocked(api.traffic.destinations).mockReset()
    vi.mocked(api.traffic.destinations).mockImplementation((p: Ask = {}) => {
      if (p.offset) return new Promise((resolve) => (land = resolve))
      return Promise.resolve(p.window === '7d' ? fresh : first)
    })
    await w.get('select[aria-label="Window"]').setValue('1h')
    await flushPromises()
    await must(w.findAll('button').find((b) => b.text() === 'Load more')).trigger('click')
    expect(api.traffic.destinations).toHaveBeenLastCalledWith(
      expect.objectContaining({ offset: 2 }),
    )
    await w.get('select[aria-label="Window"]').setValue('7d')
    await flushPromises()
    land({
      ...first,
      entries: [{ ...must(rows[1]), destination: 'stale.example' }],
      more: false,
    })
    await flushPromises()
    const body = w.findAll('tbody tr')
    expect(body).toHaveLength(1)
    expect(must(body[0]).text()).toContain('other.example')
    expect(w.text()).not.toContain('stale.example')
  })

  // Rows move down between two pages: the one already held is not shown twice.
  it('shows a row once when the next page repeats it', async () => {
    const { w } = await open()
    vi.mocked(api.traffic.destinations).mockReset()
    vi.mocked(api.traffic.destinations).mockImplementation((p: Ask = {}) =>
      Promise.resolve(
        p.offset
          ? {
              window: '24h',
              sort: 'total',
              dir: 'desc',
              geo: { enabled: false },
              enabled: true,
              entries: [rows[1]!, other],
              more: false,
              held: 40,
            }
          : {
              window: '24h',
              sort: 'total',
              dir: 'desc',
              geo: { enabled: false },
              enabled: true,
              entries: rows,
              more: true,
              next: 2,
              held: 40,
            },
      ),
    )
    await w.get('select[aria-label="Window"]').setValue('1h')
    await flushPromises()
    await must(w.findAll('button').find((b) => b.text() === 'Load more')).trigger('click')
    await flushPromises()
    const body = w.findAll('tbody tr')
    expect(body).toHaveLength(3)
    expect(body.map((r) => r.text()).filter((t) => t.includes('This router'))).toHaveLength(1)
    expect(w.text()).toContain('other.example')
  })

  // The line of a failed Load more goes once a read of the list succeeds.
  it('clears the error of a failed page when the list is read again', async () => {
    const { w } = await open({ page: { more: true, next: 2 } })
    vi.mocked(api.traffic.destinations).mockRejectedValueOnce(new Error('page refused'))
    await must(w.findAll('button').find((b) => b.text() === 'Load more')).trigger('click')
    await flushPromises()
    expect(w.text()).toContain('page refused')
    await w.get('select[aria-label="Window"]').setValue('1h')
    await flushPromises()
    expect(w.text()).not.toContain('page refused')
  })

  // A reconnect reads the first page again, which Live does and history must not.
  it('reads again on a reconnect only while Live is on', async () => {
    const { w } = await open({ page: { more: true, next: 2 } })
    const reads = () => vi.mocked(api.traffic.destinations).mock.calls.length
    FakeSource.last?.onopen?.()
    const before = reads()
    FakeSource.last?.onopen?.()
    await flushPromises()
    expect(reads()).toBe(before + 1)
    await must(w.findAll('button').find((b) => b.text() === 'Load more')).trigger('click')
    await flushPromises()
    const paged = reads()
    FakeSource.last?.onopen?.()
    await flushPromises()
    expect(reads()).toBe(paged)
  })

  // A Live read in flight when Load more is asked must not undo it, whichever
  // lands first.
  describe('a Live read racing Load more', () => {
    const first: ServerTrafficDestinations = {
      window: '1h',
      sort: 'total',
      dir: 'desc',
      enabled: true,
      entries: rows,
      more: true,
      next: 2,
      held: 40,
      geo: { enabled: false },
    }
    const second = { ...first, entries: [other], more: false, next: undefined }

    async function race(landFirst: 'read' | 'more') {
      const { w } = await open()
      const landed: Record<string, (v: ServerTrafficDestinations) => void> = {}
      let hold = false
      vi.mocked(api.traffic.destinations).mockReset()
      vi.mocked(api.traffic.destinations).mockImplementation((p: Ask = {}) => {
        const kind = p.offset ? 'more' : 'read'
        if (!hold && kind === 'read') return Promise.resolve(first)
        return new Promise((resolve) => (landed[kind] = resolve))
      })
      await w.get('select[aria-label="Window"]').setValue('1h')
      await flushPromises()
      hold = true
      FakeSource.last?.onmessage?.({ data: JSON.stringify({ kind: 'devices' }) })
      await must(w.findAll('button').find((b) => b.text() === 'Load more')).trigger('click')
      landed[landFirst]?.(landFirst === 'read' ? first : second)
      await flushPromises()
      landed[landFirst === 'read' ? 'more' : 'read']?.(landFirst === 'read' ? second : first)
      await flushPromises()
      return w
    }

    it('keeps the page when the read lands first', async () => {
      const w = await race('read')
      expect(w.findAll('tbody tr')).toHaveLength(3)
    })

    it('keeps the page when the page lands first', async () => {
      const w = await race('more')
      expect(w.findAll('tbody tr')).toHaveLength(3)
    })

    it('leaves Live off', async () => {
      const w = await race('read')
      const reads = vi.mocked(api.traffic.destinations).mock.calls.length
      FakeSource.last?.onmessage?.({ data: JSON.stringify({ kind: 'devices' }) })
      await flushPromises()
      expect(vi.mocked(api.traffic.destinations).mock.calls.length).toBe(reads)
      expect(w.findAll('tbody tr')).toHaveLength(3)
    })
  })

  describe('sorting', () => {
    type Wrapper = Awaited<ReturnType<typeof open>>['w']
    const header = (w: Wrapper, label: string) =>
      must(w.findAll('thead th button').find((b) => b.text().includes(label)))
    const lastAsked = () => vi.mocked(api.traffic.destinations).mock.lastCall?.[0]

    it('opens busiest first', async () => {
      await open()
      expect(lastAsked()).toMatchObject(busiest)
    })

    // One header over Total, Down and Up: a click moves to the next figure,
    // and Total is the way back.
    it('moves the Traffic header through down, up and total', async () => {
      const { w } = await open()
      await header(w, 'Total').trigger('click')
      await flushPromises()
      expect(lastAsked()).toMatchObject({ sort: 'down', dir: 'desc' })
      await header(w, 'Down').trigger('click')
      await flushPromises()
      expect(lastAsked()).toMatchObject({ sort: 'up', dir: 'desc' })
      await header(w, 'Up').trigger('click')
      await flushPromises()
      expect(lastAsked()).toMatchObject(busiest)
    })

    it('asks for a column in its own direction, then the other', async () => {
      const { w } = await open()
      await header(w, 'Destination').trigger('click')
      await flushPromises()
      expect(lastAsked()).toMatchObject({ sort: 'destination', dir: 'asc' })
      await header(w, 'Destination').trigger('click')
      await flushPromises()
      expect(lastAsked()).toMatchObject({ sort: 'destination', dir: 'desc' })
      await header(w, 'Last seen').trigger('click')
      await flushPromises()
      expect(lastAsked()).toMatchObject({ sort: 'lastSeen', dir: 'desc' })
      await header(w, 'Last seen').trigger('click')
      await flushPromises()
      expect(lastAsked()).toMatchObject({ sort: 'lastSeen', dir: 'asc' })
    })

    // With one device chosen its column is gone, so is its place in the order.
    it('leaves the Device order out once a device is chosen', async () => {
      const { w } = await open()
      const options = () =>
        w
          .get('select[aria-label="Sort"]')
          .findAll('option')
          .map((o) => o.element.value)
      await header(w, 'Device').trigger('click')
      await flushPromises()
      expect(lastAsked()).toMatchObject({ sort: 'device', dir: 'asc' })
      expect(options()).toContain('device')
      const reads = vi.mocked(api.traffic.destinations).mock.calls.length
      await w.get('select[aria-label="Device"]').setValue('a8:bb:cc:00:00:05')
      await flushPromises()
      expect(lastAsked()).toMatchObject({ device: 'a8:bb:cc:00:00:05', sort: 'total', dir: 'desc' })
      expect(vi.mocked(api.traffic.destinations).mock.calls.length).toBe(reads + 1)
      expect(options()).not.toContain('device')
    })

    it('sends the choice of the select', async () => {
      const { w } = await open()
      await w.get('select[aria-label="Sort"]').setValue('connections')
      await flushPromises()
      expect(lastAsked()).toMatchObject({ sort: 'connections', dir: 'desc' })
      await w.get('select[aria-label="Sort"]').setValue('service')
      await flushPromises()
      expect(lastAsked()).toMatchObject({ sort: 'service', dir: 'asc' })
    })

    it('keeps the order for a Live read and for the next page', async () => {
      const { w } = await open()
      await header(w, 'Connections').trigger('click')
      await flushPromises()
      const reads = vi.mocked(api.traffic.destinations).mock.calls.length
      FakeSource.last?.onmessage?.({ data: JSON.stringify({ kind: 'devices' }) })
      await flushPromises()
      expect(vi.mocked(api.traffic.destinations).mock.calls.length).toBeGreaterThan(reads)
      expect(lastAsked()).toMatchObject({ sort: 'connections', dir: 'desc' })
      expect(lastAsked()).not.toHaveProperty('offset')

      vi.mocked(api.traffic.destinations).mockResolvedValue({
        window: '24h',
        sort: 'total',
        dir: 'desc',
        geo: { enabled: false },
        enabled: true,
        entries: rows,
        more: true,
        next: 2,
        held: 40,
      })
      await header(w, 'Destination').trigger('click')
      await flushPromises()
      await must(w.findAll('button').find((b) => b.text() === 'Load more')).trigger('click')
      await flushPromises()
      expect(lastAsked()).toMatchObject({ sort: 'destination', dir: 'asc', offset: 2 })
    })

    it('drops a page asked for before the order changed', async () => {
      const { w } = await open()
      const first: ServerTrafficDestinations = {
        window: '24h',
        sort: 'total',
        dir: 'desc',
        geo: { enabled: false },
        enabled: true,
        entries: rows,
        more: true,
        next: 2,
        held: 40,
      }
      let land: (v: ServerTrafficDestinations) => void = () => {}
      vi.mocked(api.traffic.destinations).mockReset()
      vi.mocked(api.traffic.destinations).mockImplementation((p: Ask = {}) => {
        if (p.offset) return new Promise((resolve) => (land = resolve))
        return Promise.resolve({ ...first, entries: [other] })
      })
      await w.get('select[aria-label="Window"]').setValue('1h')
      await flushPromises()
      await must(w.findAll('button').find((b) => b.text() === 'Load more')).trigger('click')
      await header(w, 'Destination').trigger('click')
      await flushPromises()
      land({ ...first, entries: [{ ...must(rows[1]), destination: 'stale.example' }], more: false })
      await flushPromises()
      expect(w.text()).not.toContain('stale.example')
    })

    // The empty row spans what is shown, a Device column or not.
    it('spans the empty row over the columns shown', async () => {
      const { w } = await open()
      vi.mocked(api.traffic.destinations).mockResolvedValue({
        window: '24h',
        sort: 'total',
        dir: 'desc',
        geo: { enabled: false },
        enabled: true,
        entries: [],
        more: false,
        held: 0,
      })
      await w.get('select[aria-label="Window"]').setValue('1h')
      await flushPromises()
      const span = () => Number(w.get('tbody td[colspan]').attributes('colspan'))
      expect(span()).toBe(w.findAll('thead th').length)
      await w.get('select[aria-label="Device"]').setValue('a8:bb:cc:00:00:05')
      await flushPromises()
      expect(span()).toBe(w.findAll('thead th').length)
    })
  })

  describe('countries', () => {
    const GEO = {
      enabled: true,
      source: 'registries',
      fetchedAt: '2026-12-01T00:00:00Z',
      ranges: 213383,
    }
    const located = [
      { ...must(rows[0]), country: 'de' },
      { ...must(rows[1]), country: 'zz' },
    ]
    const lastAsked = () => vi.mocked(api.traffic.destinations).mock.lastCall?.[0]
    const withCountries = () =>
      open({
        traffic: { devices: true, destinations: { enabled: true, countries: true } },
        page: { geo: GEO, entries: located, countryCodes: ['us', 'de'] },
      })

    // Off, the draft carries no key, so an untouched save stays untouched.
    it('writes the switch to the draft and removes it again', async () => {
      const { w, config } = await open()
      const box = w.get('#destinations-countries')
      expect(box.attributes('disabled')).toBeUndefined()
      await box.setValue(true)
      expect(draftOf(config).traffic?.destinations).toEqual({ enabled: true, countries: true })
      await w.get('#destinations-entries').setValue('50000')
      expect(draftOf(config).traffic?.destinations).toEqual({
        enabled: true,
        countries: true,
        entries: 50000,
      })
      await w.get('#destinations-entries').setValue('')
      await box.setValue(false)
      expect(draftOf(config).traffic?.destinations).toEqual({ enabled: true })
      expect(config.dirty).toBe(false)
    })

    // The box is locked while recording is off, so none may be left ticked.
    it('removes the switch from the draft when recording goes off', async () => {
      const { w, config } = await open({ traffic: { devices: true }, enabled: false })
      await w.get('#destinations-enabled').setValue(true)
      await w.get('#destinations-countries').setValue(true)
      expect(draftOf(config).traffic?.destinations).toEqual({ enabled: true, countries: true })
      await w.get('#destinations-enabled').setValue(false)
      expect(draftOf(config).traffic).toEqual({ devices: true })
      expect(config.dirty).toBe(false)
    })

    it('leaves the switch disabled while recording is off', async () => {
      const { w } = await open({ traffic: { devices: true }, enabled: false })
      expect(w.get('#destinations-countries').attributes('disabled')).toBeDefined()
    })

    it('shows the country only while the table is on', async () => {
      const off = await open()
      expect(off.w.find('select[aria-label="Country"]').exists()).toBe(false)
      expect(off.w.findAll('thead th')).toHaveLength(7)
      expect(
        off.w
          .find('select[aria-label="Sort"]')
          .findAll('option')
          .map((o) => o.element.value),
      ).not.toContain('country')

      const { w } = await withCountries()
      expect(w.find('select[aria-label="Country"]').exists()).toBe(true)
      expect(w.findAll('thead th')).toHaveLength(8)
      expect(
        w
          .get('select[aria-label="Sort"]')
          .findAll('option')
          .map((o) => o.element.value),
      ).toContain('country')
      const cells = w.findAll('tbody tr').map((r) => r.text())
      expect(cells[0]).toContain('Germany')
      expect(cells[1]).toContain('zz')
    })

    it('offers the countries by name and sends the choice', async () => {
      const { w } = await withCountries()
      const select = w.get('select[aria-label="Country"]')
      expect(select.findAll('option').map((o) => o.element.value)).toEqual(['', 'de', 'us'])
      expect(lastAsked()).not.toHaveProperty('country')
      await select.setValue('de')
      await flushPromises()
      expect(lastAsked()).toMatchObject({ country: 'de', sort: 'total', dir: 'desc' })
      // The chosen one stays in the list when the rows no longer name it.
      vi.mocked(api.traffic.destinations).mockResolvedValue({
        window: '24h',
        sort: 'total',
        dir: 'desc',
        enabled: true,
        entries: [],
        more: false,
        held: 0,
        geo: GEO,
        countryCodes: ['us'],
      })
      await w.get('select[aria-label="Window"]').setValue('1h')
      await flushPromises()
      expect(
        w
          .get('select[aria-label="Country"]')
          .findAll('option')
          .map((o) => o.element.value),
      ).toEqual(['', 'de', 'us'])
    })

    // Switched off while the reader pages through history: the next page says so.
    it('drops the country column when a later page finds the table off', async () => {
      const { w } = await open({
        traffic: { devices: true, destinations: { enabled: true, countries: true } },
        page: { geo: GEO, entries: located, countryCodes: ['de'], more: true, next: 2 },
      })
      vi.mocked(api.traffic.destinations).mockResolvedValue({
        window: '24h',
        sort: 'total',
        dir: 'desc',
        enabled: true,
        entries: [other],
        more: false,
        held: 40,
        geo: { enabled: false },
      })
      await must(w.findAll('button').find((b) => b.text() === 'Load more')).trigger('click')
      await flushPromises()
      expect(w.find('select[aria-label="Country"]').exists()).toBe(false)
      expect(w.findAll('thead th')).toHaveLength(7)
    })

    it('spans the empty row over the Country column too', async () => {
      const { w } = await open({
        traffic: { devices: true, destinations: { enabled: true, countries: true } },
        page: { geo: GEO, entries: [] },
      })
      const span = () => Number(w.get('tbody td[colspan]').attributes('colspan'))
      expect(span()).toBe(w.findAll('thead th').length)
      await w.get('select[aria-label="Device"]').setValue('a8:bb:cc:00:00:05')
      await flushPromises()
      expect(span()).toBe(w.findAll('thead th').length)
    })

    it('sorts by the country header', async () => {
      const { w } = await withCountries()
      const header = must(w.findAll('thead th button').find((b) => b.text() === 'Country'))
      await header.trigger('click')
      await flushPromises()
      expect(lastAsked()).toMatchObject({ sort: 'country', dir: 'asc' })
    })

    it('drops the country choice and order when the table goes off', async () => {
      const { w } = await withCountries()
      await w.get('select[aria-label="Country"]').setValue('de')
      await w.get('select[aria-label="Sort"]').setValue('country')
      await flushPromises()
      expect(lastAsked()).toMatchObject({ country: 'de', sort: 'country' })
      vi.mocked(api.traffic.destinations).mockResolvedValue({
        window: '24h',
        sort: 'total',
        dir: 'desc',
        enabled: true,
        entries: [],
        more: false,
        held: 0,
        geo: { enabled: false },
      })
      await w.get('select[aria-label="Window"]').setValue('1h')
      await flushPromises()
      expect(w.find('select[aria-label="Country"]').exists()).toBe(false)
      expect(lastAsked()).not.toHaveProperty('country')
      expect(lastAsked()).toMatchObject({ sort: 'total', dir: 'desc' })
    })

    // Until the first read lands the router's state is not known.
    it('says nothing of the table before the first read lands', async () => {
      const { w } = await open({
        traffic: { devices: true, destinations: { enabled: true, countries: true } },
        pending: new Promise(() => {}),
      })
      expect(w.text()).not.toContain('Apply the draft to download it.')
    })

    it('does not name a source the router has not said', async () => {
      const { w } = await open({
        traffic: { devices: true, destinations: { enabled: true, countries: true } },
        page: { geo: { enabled: true } },
      })
      expect(w.text()).toContain('Not downloaded yet.')
      expect(w.text()).not.toContain('Not downloaded from')
    })

    it('shows the error of the last fetch', async () => {
      const { w } = await open({
        traffic: { devices: true, destinations: { enabled: true, countries: true } },
        page: { geo: { enabled: true, source: 'registries', lastError: 'refused by a registry' } },
      })
      expect(w.text()).toContain('refused by a registry')
    })
  })

  describe('new destinations', () => {
    const lastAsked = () => vi.mocked(api.traffic.destinations).mock.lastCall?.[0]
    const flagged = [
      { ...must(rows[0]), new: true, firstSeen: '2026-12-06T10:00:00Z' },
      must(rows[1]),
    ]

    it('flags only the rows that are new, with the first contact', async () => {
      const { w } = await open({ page: { entries: flagged } })
      const body = w.findAll('tbody tr')
      const badge = must(body[0]).find('.badge')
      expect(badge.exists()).toBe(true)
      expect(badge.attributes('title')).toBeTruthy()
      expect(must(body[1]).find('.badge').exists()).toBe(false)
    })

    it('sends the choice to show only the new ones', async () => {
      const { w } = await open()
      expect(lastAsked()).not.toHaveProperty('new')
      const show = w.get('select[aria-label="Show"]')
      expect(show.findAll('option').map((o) => o.element.value)).toEqual(['', '1'])
      await show.setValue('1')
      await flushPromises()
      expect(lastAsked()).toMatchObject({ new: '1', sort: 'total', dir: 'desc' })
      await show.setValue('')
      await flushPromises()
      expect(lastAsked()).not.toHaveProperty('new')
    })

    it('sorts by the New header and the select, newest first', async () => {
      const { w } = await open()
      const header = () => must(w.findAll('thead th button').find((b) => b.text() === 'New'))
      await header().trigger('click')
      await flushPromises()
      expect(lastAsked()).toMatchObject({ sort: 'new', dir: 'desc' })
      await header().trigger('click')
      await flushPromises()
      expect(lastAsked()).toMatchObject({ sort: 'new', dir: 'asc' })
      await w.get('select[aria-label="Sort"]').setValue('total')
      await flushPromises()
      await w.get('select[aria-label="Sort"]').setValue('new')
      await flushPromises()
      expect(lastAsked()).toMatchObject({ sort: 'new', dir: 'desc' })
    })
  })

  it('shows no table while destinations are not recorded', async () => {
    const { w } = await open({ traffic: { devices: true }, enabled: false })
    expect(w.find('table').exists()).toBe(false)
  })

  // Clear forgets the router's destinations, files included, and reads
  // them again. The devices are the Devices tab's to clear.
  it('clears the destinations, once asked', async () => {
    const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
    const { w } = await open()
    const reads = vi.mocked(api.traffic.destinations).mock.calls.length
    await must(w.findAll('button').find((b) => b.text() === 'Clear')).trigger('click')
    await flushPromises()
    expect(ask).toHaveBeenCalledWith(
      expect.objectContaining({
        question: 'Clear the destinations?',
        description: 'Every destination it holds is dropped.',
      }),
    )
    expect(api.traffic.clearDestinations).toHaveBeenCalledOnce()
    expect(vi.mocked(api.traffic.destinations).mock.calls.length).toBeGreaterThan(reads)
  })
})
