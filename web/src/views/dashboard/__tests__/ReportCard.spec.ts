import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { ApiError, api } from '@/lib/api'
import type { ReportEntry, StatusReport } from '@/lib/report'
import { useAuthStore } from '@/stores/auth'
import { must, sessionOf } from '@/test/fixtures'
import ReportCard from '@/views/dashboard/ReportCard.vue'
import ReportDialog from '@/views/dashboard/ReportDialog.vue'

vi.mock('@/lib/api', async (original) => ({
  ...(await original<typeof import('@/lib/api')>()),
  api: { reports: { run: vi.fn(), get: vi.fn() } },
}))

const entry = (over: Partial<ReportEntry> = {}): ReportEntry => ({
  id: 'r1',
  at: '2026-12-12T07:00:00Z',
  window: '24h',
  trigger: 'daily',
  level: 'warn',
  title: 'Daily report: 2 things need attention',
  summarised: false,
  ...over,
})

const full = (over: Partial<StatusReport> = {}): StatusReport => ({
  id: 'r1',
  at: '2026-12-12T07:00:00Z',
  from: '2026-12-11T07:00:00Z',
  to: '2026-12-12T07:00:00Z',
  window: '24h',
  trigger: 'manual',
  level: 'warn',
  title: 'Daily report: 2 things need attention',
  sections: [],
  attention: [],
  ...over,
})

function mountCard(props: { reports?: ReportEntry[]; loaded?: boolean } = {}, role = 'admin') {
  useAuthStore().user = sessionOf({ username: 'u', role })
  return mount(ReportCard, {
    props,
    global: { stubs: { ReportDialog: true } },
  })
}

const dialog = (w: VueWrapper) => w.getComponent(ReportDialog)
const runButton = (w: VueWrapper) =>
  must(w.findAll('button').find((b) => b.text().startsWith('Run') || b.text() === 'Running…'))
const viewButton = (w: VueWrapper) => must(w.findAll('button').find((b) => b.text() === 'View'))

describe('ReportCard', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.resetAllMocks()
  })

  it('is titled in title case', () => {
    expect(mountCard().get('h2').text()).toBe('Status Report')
  })

  it('holds a placeholder until the list has been read, and states nothing yet', () => {
    const w = mountCard({ loaded: false })
    expect(w.get('section').attributes('aria-busy')).toBe('true')
    expect(w.get('[data-reading]').findAll('.skeleton')).toHaveLength(2)
    expect(w.text()).toContain('Reading…')
    expect(w.text()).not.toContain('No report')
  })

  it('says there is no report when the router keeps none', () => {
    const w = mountCard({ reports: [] })
    expect(w.get('section').attributes('aria-busy')).toBeUndefined()
    expect(w.text()).toContain('No report since the router started.')
    expect(w.find('dl').exists()).toBe(false)
  })

  it('shows the last report: its title, level and when it was built and by what', () => {
    const w = mountCard({
      reports: [entry(), entry({ id: 'r0', title: 'Older', trigger: 'manual' })],
    })
    const text = w.get('dl').text()
    expect(text).toContain('Daily report: 2 things need attention')
    expect(text).toContain('attention')
    expect(text).toContain(`${new Date('2026-12-12T07:00:00Z').toLocaleString()}, daily`)
    expect(text).not.toContain('Older')
    expect(text).not.toContain('AI summary')
  })

  it('says when the last report has an AI summary, and words a quiet one as ok', () => {
    const w = mountCard({
      reports: [
        entry({
          summarised: true,
          level: 'ok',
          trigger: 'run-now',
          title: 'Daily report: all quiet',
        }),
      ],
    })
    expect(w.get('dl').text()).toContain(', run now, with an AI summary')
    expect(w.get('dl .badge').text()).toBe('ok')
    expect(w.get('dl .badge').classes()).toContain('badge-ok')
  })

  describe('Run report', () => {
    it('offers the two windows, a day first', () => {
      const w = mountCard()
      const select = w.get<HTMLSelectElement>('select[aria-label="Report window"]')
      expect(select.findAll('option').map((o) => o.text())).toEqual([
        'Last 24 hours',
        'Last 7 days',
      ])
      expect(select.element.value).toBe('24h')
    })

    it('builds the report of the chosen window and opens it from the answer, with no second read', async () => {
      const built = full({ id: 'r9', title: 'Daily report: all quiet', level: 'info' })
      vi.mocked(api.reports.run).mockResolvedValue(built)
      const w = mountCard()
      await w.get('select').setValue('7d')
      await runButton(w).trigger('click')
      await flushPromises()
      expect(api.reports.run).toHaveBeenCalledWith('7d')
      expect(api.reports.get).not.toHaveBeenCalled()
      expect(dialog(w).props('report')).toEqual(built)
      expect(dialog(w).props('open')).toBe(true)
      expect(w.emitted('changed')).toHaveLength(1)
    })

    it('is open to a viewer too, since a plain report sends nothing', async () => {
      vi.mocked(api.reports.run).mockResolvedValue(full())
      const w = mountCard({}, 'viewer')
      expect(runButton(w).attributes('disabled')).toBeUndefined()
      await runButton(w).trigger('click')
      await flushPromises()
      expect(api.reports.run).toHaveBeenCalledWith('24h')
    })

    it('shows it is running, and cannot be pressed twice', async () => {
      let done: (r: StatusReport) => void = () => undefined
      vi.mocked(api.reports.run).mockReturnValue(new Promise((resolve) => (done = resolve)))
      const w = mountCard()
      await runButton(w).trigger('click')
      expect(runButton(w).text()).toBe('Running…')
      expect(runButton(w).attributes('disabled')).toBeDefined()
      expect(runButton(w).attributes('aria-busy')).toBe('true')
      expect(w.get('select').attributes('disabled')).toBeDefined()
      done(full())
      await flushPromises()
      expect(runButton(w).text()).toBe('Run report')
    })

    it('says why it failed, and opens nothing', async () => {
      vi.mocked(api.reports.run).mockRejectedValue(
        new ApiError(429, 'too many requests', [], 'rate_limited'),
      )
      const w = mountCard()
      await runButton(w).trigger('click')
      await flushPromises()
      expect(w.get('[role=alert]').text()).toBe('too many requests')
      expect(dialog(w).props('open')).toBe(false)
      expect(w.emitted('changed')).toBeUndefined()
    })
  })

  describe('View', () => {
    it('opens the kept report by its id', async () => {
      const kept = full({ title: 'Daily report: 2 things need attention' })
      vi.mocked(api.reports.get).mockResolvedValue(kept)
      const w = mountCard({ reports: [entry()] })
      await viewButton(w).trigger('click')
      await flushPromises()
      expect(api.reports.get).toHaveBeenCalledWith('r1')
      expect(dialog(w).props('report')).toEqual(kept)
      expect(dialog(w).props('open')).toBe(true)
    })

    it('says a report that has aged out is gone, and asks for the list again', async () => {
      vi.mocked(api.reports.get).mockRejectedValue(new ApiError(404, 'not found', [], 'not_found'))
      const w = mountCard({ reports: [entry()] })
      await viewButton(w).trigger('click')
      await flushPromises()
      expect(w.get('[role=alert]').text()).toBe('That report is no longer kept.')
      expect(dialog(w).props('open')).toBe(false)
      expect(w.emitted('changed')).toHaveLength(1)
    })

    it('drops an old failure once a report has been run', async () => {
      vi.mocked(api.reports.get).mockRejectedValue(new ApiError(404, 'not found', [], 'not_found'))
      vi.mocked(api.reports.run).mockResolvedValue(full())
      const w = mountCard({ reports: [entry()] })
      await viewButton(w).trigger('click')
      await flushPromises()
      expect(w.find('[role=alert]').exists()).toBe(true)
      await runButton(w).trigger('click')
      await flushPromises()
      expect(w.find('[role=alert]').exists()).toBe(false)
    })
  })

  it('asks for the list again when the dialog has made a summary', async () => {
    const w = mountCard({ reports: [entry()] })
    dialog(w).vm.$emit('summarised', full())
    await flushPromises()
    expect(w.emitted('changed')).toHaveLength(1)
  })
})
