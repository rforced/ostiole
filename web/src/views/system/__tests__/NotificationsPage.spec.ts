import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { api } from '@/lib/api'
import { formatDay } from '@/lib/report'
import type { NotifyStatus } from '@/lib/types.gen'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import NotificationsPage from '@/views/system/NotificationsPage.vue'
import { configOf, fixture, sessionOf, draftOf, must } from '@/test/fixtures'

vi.mock('@/lib/api', () => ({
  api: { notifications: { status: vi.fn(), test: vi.fn() }, reports: { timeCheck: vi.fn() } },
}))

const config = (notifications?: object) =>
  configOf({
    version: 11,
    system: {},
    zones: [],
    interfaces: [],
    rules: [],
    ...(notifications ? { notifications } : {}),
  })

async function open(notifications?: object, role = 'admin') {
  useAuthStore().user = sessionOf({ username: role, role })
  const store = useConfigStore()
  store.saved = config(notifications)
  store.replaceDraft(config(notifications))
  const wrapper = mount(NotificationsPage)
  await flushPromises()
  return { wrapper, store }
}

const button = (w: VueWrapper, text: string) =>
  must(w.findAll('button').find((b) => b.text().includes(text)))
const toggle = (w: VueWrapper, label: string) =>
  must(
    w
      .findAll<HTMLInputElement>('input[type="checkbox"]')
      .find((i) => i.element.labels?.[0]?.textContent?.includes(label)),
  )

describe('NotificationsPage', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    vi.mocked(api.notifications.status).mockResolvedValue(
      fixture<NotifyStatus>({ targets: {}, recent: [] }),
    )
    vi.mocked(api.reports.timeCheck).mockResolvedValue({})
  })

  it('writes mail settings into the draft and takes them out again', async () => {
    const { wrapper, store } = await open()
    await toggle(wrapper, 'Send mail').setValue(true)
    await wrapper.get('#nt-server').setValue('smtp.example.net')
    await wrapper.get('#nt-security').setValue('tls')
    await wrapper.get('#nt-to').setValue('a@example.net, b@example.net')
    expect(must(draftOf(store).notifications).email).toEqual({
      enabled: true,
      server: 'smtp.example.net',
      security: 'tls',
      to: ['a@example.net', 'b@example.net'],
    })
    // Put back, the draft matches what is saved and the apply bar stays quiet.
    await toggle(wrapper, 'Send mail').setValue(false)
    await wrapper.get('#nt-server').setValue('')
    await wrapper.get('#nt-security').setValue('starttls')
    await wrapper.get('#nt-to').setValue('')
    expect(draftOf(store).notifications).toBeUndefined()
    expect(store.dirty).toBe(false)
  })

  it('mutes a kind by switching it off', async () => {
    const { wrapper, store } = await open({ enabled: true })
    const waf = toggle(wrapper, 'web application firewall')
    expect(waf.element.checked).toBe(true)
    await waf.setValue(false)
    expect(must(draftOf(store).notifications).mute).toEqual(['waf'])
    await waf.setValue(true)
    expect(must(draftOf(store).notifications).mute).toBeUndefined()

    const tsLink = toggle(wrapper, 'Tailscale loses its connection')
    expect(tsLink.element.checked).toBe(true)
    await tsLink.setValue(false)
    expect(must(draftOf(store).notifications).mute).toEqual(['tailscale-link'])
  })

  // The test goes to what the form says, before anything is applied.
  it('sends a test from the draft', async () => {
    vi.mocked(api.notifications.test).mockResolvedValue([
      { target: 'email' },
      { target: 'webhook', error: 'hooks.example.net answered 404 Not Found' },
    ])
    const settings = { email: { enabled: true, server: 'smtp.example.net' } }
    const { wrapper } = await open(settings)
    await button(wrapper, 'Send a test').trigger('click')
    await flushPromises()
    expect(api.notifications.test).toHaveBeenCalledWith(settings)
    expect(wrapper.text()).toContain('Mail: sent.')
    expect(wrapper.text()).toContain('Webhook: hooks.example.net answered 404 Not Found')
  })

  it('lists what went out and where', async () => {
    vi.mocked(api.notifications.status).mockResolvedValue(
      fixture<NotifyStatus>({
        targets: { email: { lastTried: '2026-09-24T13:04:00Z', lastSent: '2026-09-24T13:04:00Z' } },
        recent: [
          {
            time: '2026-09-24T13:04:00Z',
            events: [{ kind: 'gateway-down', level: 'ok', title: 'Gateway wan is down' }],
            sent: ['email'],
            failed: { webhook: 'refused' },
          },
        ],
      }),
    )
    const { wrapper } = await open({ enabled: true })
    const text = wrapper.text()
    expect(text).toContain('Resolved: Gateway wan is down')
    expect(text).toContain('Webhook: refused')
    expect(text).not.toContain('No notifications.')
  })

  // Where the router's news goes is an admin's to say; everyone else reads.
  it('keeps the settings from an operator', async () => {
    const { wrapper } = await open({ enabled: true }, 'operator')
    expect(wrapper.text()).toContain('Only an admin can change this.')
    expect(wrapper.get('#nt-enabled').attributes('disabled')).toBeDefined()
    for (const f of wrapper.findAll('fieldset')) expect(f.attributes('disabled')).toBeDefined()
    expect(button(wrapper, 'Send a test').attributes('disabled')).toBeDefined()
  })

  describe('the daily report', () => {
    it('writes its switch and its time into the draft and takes them out again', async () => {
      const { wrapper, store } = await open({ enabled: true })
      await toggle(wrapper, 'Send a daily report').setValue(true)
      await wrapper.get('#nt-report-time').setValue('06:30')
      expect(must(draftOf(store).notifications).report).toEqual({ enabled: true, time: '06:30' })
      await toggle(wrapper, 'Send a daily report').setValue(false)
      await wrapper.get('#nt-report-time').setValue('')
      expect(must(draftOf(store).notifications).report).toBeUndefined()
      expect(store.dirty).toBe(false)
    })

    // An unset time is the router's 07:00, and stays unset until someone types one.
    it('shows the default as a placeholder and leaves the draft alone untouched', async () => {
      const { wrapper, store } = await open({ enabled: true, report: { enabled: true } })
      const time = wrapper.get<HTMLInputElement>('#nt-report-time')
      expect(time.element.value).toBe('')
      expect(time.attributes('placeholder')).toBe('07:00')
      expect(toggle(wrapper, 'Send a daily report').element.checked).toBe(true)
      expect(store.dirty).toBe(false)
      expect(must(draftOf(store).notifications).report).toEqual({ enabled: true })
    })

    it('reads a saved time into the field', async () => {
      const { wrapper } = await open({ enabled: true, report: { enabled: true, time: '23:15' } })
      expect(wrapper.get<HTMLInputElement>('#nt-report-time').element.value).toBe('23:15')
    })

    // The draft holds what was typed, so Apply cannot commit the time from before, and the router refuses it.
    it('keeps a time that is not HH:MM in the draft as typed, says so, and drops it when emptied', async () => {
      const { wrapper, store } = await open({
        enabled: true,
        report: { enabled: true, time: '06:30' },
      })
      for (const bad of ['7:00', '24:00', '09:60', 'noon']) {
        await wrapper.get('#nt-report-time').setValue(bad)
        expect(wrapper.text()).toContain('Write the time as HH:MM, from 00:00 to 23:59.')
        expect(wrapper.get('#nt-report-time').attributes('aria-invalid')).toBe('true')
        expect(must(draftOf(store).notifications).report).toEqual({ enabled: true, time: bad })
        expect(store.dirty).toBe(true)
      }
      await wrapper.get('#nt-report-time').setValue('08:05')
      expect(wrapper.text()).not.toContain('Write the time as HH:MM')
      expect(must(draftOf(store).notifications).report).toEqual({ enabled: true, time: '08:05' })

      await wrapper.get('#nt-report-time').setValue('noon')
      await wrapper.get('#nt-report-time').setValue('')
      expect(wrapper.text()).not.toContain('Write the time as HH:MM')
      expect(must(draftOf(store).notifications).report).toEqual({ enabled: true })
    })

    it('shows a mended time as the saved one again, with nothing unsaved', async () => {
      const { wrapper, store } = await open({
        enabled: true,
        report: { enabled: true, time: '06:30' },
      })
      await wrapper.get('#nt-report-time').setValue('25:00')
      expect(store.dirty).toBe(true)
      await wrapper.get('#nt-report-time').setValue('06:30')
      expect(store.dirty).toBe(false)
    })

    it('says what has to be on for it to send', async () => {
      const needs = 'Needs Notifications on, with Mail or Webhook switched on.'
      const off = await open({ enabled: true, report: { enabled: true } })
      expect(off.wrapper.text()).toContain(needs)
      const mail = await open({
        enabled: true,
        email: { enabled: true },
        report: { enabled: true },
      })
      expect(mail.wrapper.text()).not.toContain(needs)
    })

    it('says what a report carries and that it replaces the daily count of blocked requests', async () => {
      const { wrapper } = await open({ enabled: true })
      const text = wrapper.text()
      expect(text).toContain(
        'replaces the daily count of what the web application firewall blocked',
      )
      expect(text).toContain('the names of gateways, sites, certificates and drives')
      expect(text).toContain('the address of this web UI')
      expect(text).toContain(
        'It never carries client addresses or device names, except in the AI summary when that is on, which is carried as written.',
      )
    })

    it('asks the router about the time only while the report is on, and names the day', async () => {
      const off = await open({ enabled: true, report: { time: '02:30' } })
      expect(api.reports.timeCheck).not.toHaveBeenCalled()
      off.wrapper.unmount()

      vi.mocked(api.reports.timeCheck).mockResolvedValue({
        skipped: '2027-03-28',
        repeated: '2027-10-31',
      })
      const { wrapper } = await open({ enabled: true, report: { enabled: true, time: '02:30' } })
      expect(api.reports.timeCheck).toHaveBeenCalledWith('02:30')
      expect(wrapper.text()).toContain(`On ${formatDay('2027-03-28')} the clocks skip this time.`)
      expect(wrapper.text()).toContain('No report is sent that day.')
      expect(wrapper.text()).toContain(`On ${formatDay('2027-10-31')} this time comes twice.`)
      expect(wrapper.text()).toContain('One report is sent.')
    })

    it('asks again for a new time, and drops the note when the answer has nothing', async () => {
      vi.mocked(api.reports.timeCheck).mockResolvedValueOnce({ skipped: '2027-03-28' })
      const { wrapper } = await open({ enabled: true, report: { enabled: true, time: '02:30' } })
      expect(wrapper.text()).toContain('the clocks skip this time')
      vi.mocked(api.reports.timeCheck).mockResolvedValueOnce({})
      await wrapper.get('#nt-report-time').setValue('09:00')
      await flushPromises()
      expect(api.reports.timeCheck).toHaveBeenLastCalledWith('09:00')
      expect(wrapper.text()).not.toContain('the clocks skip this time')
    })

    it('shows no note when the router cannot say', async () => {
      vi.mocked(api.reports.timeCheck).mockRejectedValue(new Error('unavailable'))
      const { wrapper } = await open({ enabled: true, report: { enabled: true } })
      expect(wrapper.text()).not.toContain('the clocks skip this time')
      expect(wrapper.text()).not.toContain('this time comes twice')
    })
  })
})
