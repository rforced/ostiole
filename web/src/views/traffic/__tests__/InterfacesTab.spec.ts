import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { api } from '@/lib/api'
import type { Point, TrafficLinks } from '@/lib/types.gen'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { useConfirmStore } from '@/stores/confirm'
import InterfacesTab from '@/views/traffic/InterfacesTab.vue'
import { configOf, must, sessionOf } from '@/test/fixtures'

vi.mock('@/lib/api', () => ({
  api: { traffic: { interfaces: vi.fn(), clearInterfaces: vi.fn() } },
}))

let source: FakeSource | null = null
class FakeSource {
  static CLOSED = 2
  onmessage: ((event: { data: string }) => void) | null = null
  constructor() {
    source = this
  }
  close() {}
}
const second = (t: number, down: number, up: number) =>
  must(must(source).onmessage)({
    data: JSON.stringify({
      kind: 'links',
      time: new Date(t * 1000).toISOString(),
      links: [{ id: 'eth0', down, up }],
    }),
  })

const NOW = 1_790_000_000
function answer(window: string, points: Point[] = [[NOW - 1, 1000, 2000]]): TrafficLinks {
  return {
    window,
    now: new Date(NOW * 1000).toISOString(),
    links: [
      {
        name: 'eth0',
        configured: true,
        external: true,
        description: 'Fibre',
        down: 1000,
        up: 2000,
        totals: { down: 5_000_000, up: 1_000_000 },
        since: new Date((NOW - 3600) * 1000).toISOString(),
        points,
      },
    ],
  }
}

describe('InterfacesTab', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    vi.stubGlobal('EventSource', FakeSource)
    vi.mocked(api.traffic.interfaces).mockImplementation((w) => Promise.resolve(answer(w)))
  })

  it('charts each link with its totals, and takes each second from the stream', async () => {
    const w = mount(InterfacesTab)
    await flushPromises()
    expect(api.traffic.interfaces).toHaveBeenCalledWith('5m')
    expect(w.text()).toContain('eth0')
    expect(w.text()).toContain('WAN')
    expect(w.text()).toContain('Fibre')
    expect(w.text()).toContain('5.0 MB')
    second(NOW + 1, 8_000_000, 1_000_000)
    await flushPromises()
    expect(w.text()).toContain('Down 8 Mbit/s')
    expect(must(must(w.findAll('path')[0]).attributes('d')).split('L')).toHaveLength(2)
  })

  // The speed comes from what the router runs, never from the draft.
  it('draws the speed the router shapes a link to', async () => {
    vi.mocked(api.traffic.interfaces).mockImplementation((w) =>
      Promise.resolve(answer(w, [[NOW - 1, 180_000_000, 2000]])),
    )
    const config = useConfigStore()
    config.saved = configOf({
      interfaces: [{ name: 'eth0', enabled: true, shaping: { download: 200_000_000 } }],
    })
    config.draft = configOf({
      interfaces: [{ name: 'eth0', enabled: true, shaping: { download: 50_000_000 } }],
    })
    const w = mount(InterfacesTab)
    await flushPromises()
    expect(w.findAll('[data-limit]')).toHaveLength(1)
    expect(w.text()).toContain('of 200 Mbit/s')
    expect(w.text()).not.toContain('of 50 Mbit/s')
  })

  // A link the router no longer has says so, in place of unmanaged; a
  // configured one is missing rather than removed, or disabled.
  it('marks a link the router no longer has', async () => {
    vi.mocked(api.traffic.interfaces).mockImplementation((w) => {
      const a = answer(w)
      const link = must(must(a.links)[0])
      return Promise.resolve({
        ...a,
        links: [
          { ...link, name: 'wg9', configured: false, external: false, gone: true },
          { ...link, name: 'eth7', configured: true, external: false, gone: true },
          { ...link, name: 'wg8', configured: true, disabled: true, external: false, gone: true },
          { ...link, name: 'docker0', configured: false, external: false },
          { ...link, name: 'eth9', configured: true, disabled: true, external: false },
        ],
      })
    })
    const w = mount(InterfacesTab)
    await flushPromises()
    const title = (name: string) =>
      must(w.findAll('h3').find((h) => h.text().startsWith(name))).text()
    expect(title('wg9')).toContain('removed')
    expect(title('wg9')).not.toContain('unmanaged')
    expect(title('eth7')).toContain('missing')
    expect(title('wg8')).toContain('disabled')
    expect(title('eth9')).toContain('disabled')
    expect(title('docker0')).toContain('unmanaged')
  })

  // Each second names every link the router has: one left out went away.
  // eth0 is configured, so it is missing.
  it('marks a link gone when the seconds stop naming it', async () => {
    const w = mount(InterfacesTab)
    await flushPromises()
    must(must(source).onmessage)({
      data: JSON.stringify({
        kind: 'links',
        time: new Date((NOW + 1) * 1000).toISOString(),
      }),
    })
    await flushPromises()
    expect(w.get('h3').text()).toContain('missing')
    expect(w.text()).toContain('Down 0 bit/s')
    expect(w.text()).toContain('Up 0 bit/s')
    second(NOW + 2, 1000, 1000)
    await flushPromises()
    expect(w.get('h3').text()).not.toContain('missing')
  })

  // An unmanaged link that went away may have nothing left to show, so the
  // list is read again once; a configured one is only marked.
  it('reads the list again when an unmanaged link goes away', async () => {
    let gone = false
    vi.mocked(api.traffic.interfaces).mockImplementation((w) => {
      const a = answer(w)
      const link = must(must(a.links)[0])
      const wg9 = { ...link, name: 'wg9', configured: false, external: false, gone }
      gone = true
      return Promise.resolve({ ...a, links: [link, wg9] })
    })
    mount(InterfacesTab)
    await flushPromises()
    const reads = vi.mocked(api.traffic.interfaces).mock.calls.length
    second(NOW + 1, 1000, 1000)
    await flushPromises()
    expect(vi.mocked(api.traffic.interfaces).mock.calls.length).toBe(reads + 1)
    second(NOW + 2, 1000, 1000)
    await flushPromises()
    expect(vi.mocked(api.traffic.interfaces).mock.calls.length).toBe(reads + 1)
  })

  // An apply can change which links are configured, so the list is read again.
  it('reads the links again after an apply', async () => {
    mount(InterfacesTab)
    await flushPromises()
    const reads = vi.mocked(api.traffic.interfaces).mock.calls.length
    useConfigStore().applied++
    await flushPromises()
    expect(vi.mocked(api.traffic.interfaces).mock.calls.length).toBe(reads + 1)
  })

  it('names its card after the tab', async () => {
    const w = mount(InterfacesTab)
    await flushPromises()
    expect(w.get('h2 span').text()).toBe('Interfaces')
  })

  // Off, the chart holds and the seconds wait; on again, they are drawn.
  it('holds the seconds while Live is off', async () => {
    const w = mount(InterfacesTab)
    await flushPromises()
    const live = must(w.findAll('button').find((b) => b.text() === 'Live'))
    await live.trigger('click')
    second(NOW + 1, 8_000_000, 1_000_000)
    await flushPromises()
    expect(w.text()).not.toContain('Down 8 Mbit/s')
    await live.trigger('click')
    await flushPromises()
    expect(w.text()).toContain('Down 8 Mbit/s')
  })

  // A new window keeps the old frame, dimmed, until its points arrive.
  it('keeps the old frame while another window is read', async () => {
    const w = mount(InterfacesTab)
    await flushPromises()
    let release: () => void = () => undefined
    vi.mocked(api.traffic.interfaces).mockImplementation(
      (win) => new Promise((resolve) => (release = () => resolve(answer(win)))),
    )
    await w.get('select').setValue('24h')
    expect(api.traffic.interfaces).toHaveBeenLastCalledWith('24h')
    expect(w.get('svg[role="img"]').classes()).toContain('opacity-60')
    release()
    await flushPromises()
    expect(w.get('svg[role="img"]').classes()).not.toContain('opacity-60')
    // Counting began an hour ago, inside a day.
    expect(w.text()).toMatch(/Since .+\./)
  })

  // Traffic per interface clears as every other log does: asked first, an
  // admin's, and read again after.
  it('clears what every interface moved, once asked', async () => {
    useAuthStore().user = sessionOf({ username: 'root', role: 'admin' })
    const ask = vi.spyOn(useConfirmStore(), 'ask').mockResolvedValue(true)
    const w = mount(InterfacesTab)
    await flushPromises()
    const reads = vi.mocked(api.traffic.interfaces).mock.calls.length
    await must(w.findAll('button').find((b) => b.text() === 'Clear')).trigger('click')
    await flushPromises()
    expect(ask).toHaveBeenLastCalledWith(
      expect.objectContaining({
        question: 'Clear the traffic per interface?',
        description:
          'What every interface moved and its errors are dropped. Interfaces the router no longer has go too, unless enabled in the configuration. Counting carries on.',
      }),
    )
    expect(api.traffic.clearInterfaces).toHaveBeenCalledOnce()
    expect(vi.mocked(api.traffic.interfaces).mock.calls.length).toBeGreaterThan(reads)
  })
})
