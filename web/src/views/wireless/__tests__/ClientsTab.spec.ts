import { enableAutoUnmount, flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { api } from '@/lib/api'
import type { WirelessClient } from '@/lib/types.gen'
import { fixture } from '@/test/fixtures'
import ClientsTab from '@/views/wireless/ClientsTab.vue'

vi.mock('@/lib/api', () => ({
  api: { wireless: { clients: vi.fn() } },
  ApiError: class ApiError extends Error {},
}))

// Live reads from the start, so no tab outlives its test.
enableAutoUnmount(afterEach)

describe('ClientsTab', () => {
  beforeEach(() => setActivePinia(createPinia()))

  // Connected is a time: the client that joined last comes first.
  it('sorts by signal, strongest first, and by who joined last', async () => {
    const client = (mac: string, signalDbm: number, connectedSeconds: number) =>
      fixture<WirelessClient>({
        mac,
        signalDbm,
        connectedSeconds,
        rxBytes: 0,
        txBytes: 0,
      })
    vi.mocked(api.wireless.clients).mockResolvedValue([
      client('00:11:22:00:00:01', -70, 60),
      client('00:11:22:00:00:02', -40, 7200),
      client('00:11:22:00:00:03', -55, 5),
    ])
    const wrapper = mount(ClientsTab)
    await flushPromises()
    const macs = () => wrapper.findAll('tbody tr').map((r) => r.find('.font-medium').text())
    const sortBy = (name: string) => {
      const th = wrapper.findAll('th').find((th) => th.text() === name)
      if (!th) throw new Error(`no column ${name}`)
      return th.get('button').trigger('click')
    }

    await sortBy('Signal')
    expect(macs()).toEqual(['00:11:22:00:00:02', '00:11:22:00:00:03', '00:11:22:00:00:01'])
    await sortBy('Connected')
    expect(macs()).toEqual(['00:11:22:00:00:03', '00:11:22:00:00:01', '00:11:22:00:00:02'])
  })

  // iw reports from the AP's side: AP tx is the client's download (↓)
  // and AP rx is the client's upload (↑).
  it('shows AP tx as client download and AP rx as client upload', async () => {
    vi.mocked(api.wireless.clients).mockResolvedValue([
      fixture<WirelessClient>({
        mac: '00:11:22:00:00:01',
        signalDbm: -45,
        connectedSeconds: 60,
        rxBitrate: '144.4 MBit/s',
        txBitrate: '866.7 MBit/s',
        rxBytes: 1_500,
        txBytes: 9_000_000,
      }),
    ])
    const wrapper = mount(ClientsTab)
    await flushPromises()
    const row = wrapper.get('tbody tr')
    const rates = row
      .get('[data-label="Rates"]')
      .findAll('div')
      .map((d) => d.text())
    const traffic = row
      .get('[data-label="Traffic"]')
      .findAll('div')
      .map((d) => d.text())
    expect(rates).toEqual(['↓ 866.7 MBit/s', '↑ 144.4 MBit/s'])
    expect(traffic).toEqual(['↓ 9.0 MB', '↑ 1.5 kB'])
  })

  // Clients join and leave on their own; off, the table holds still.
  it('reads again while Live is on, from the start', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] })
    try {
      vi.mocked(api.wireless.clients).mockResolvedValue([])
      const wrapper = mount(ClientsTab)
      await flushPromises()
      const live = wrapper.findAll('button').find((b) => b.text() === 'Live')
      if (!live) throw new Error('no Live button')
      expect(live.attributes('aria-pressed')).toBe('true')
      vi.advanceTimersByTime(5000)
      await flushPromises()
      expect(api.wireless.clients).toHaveBeenCalledTimes(2)
      await live.trigger('click')
      vi.advanceTimersByTime(15000)
      expect(api.wireless.clients).toHaveBeenCalledTimes(2)
    } finally {
      vi.useRealTimers()
    }
  })
})
