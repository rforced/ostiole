import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { ApiError, api } from '@/lib/api'
import type { ReportOutgoing, StatusReport } from '@/lib/report'
import type { AiSettingsReply } from '@/lib/types.gen'
import { useAuthStore } from '@/stores/auth'
import { must, sessionOf } from '@/test/fixtures'
import ReportDialog from '@/views/dashboard/ReportDialog.vue'

vi.mock('@/lib/api', async (original) => ({
  ...(await original<typeof import('@/lib/api')>()),
  api: {
    ai: { settings: vi.fn() },
    reports: { outgoing: vi.fn(), summarise: vi.fn() },
  },
}))

const stubs = {
  AppDialog: {
    props: ['open', 'title', 'description', 'readOnly'],
    template:
      '<div v-if="open" :data-title="title" :data-description="description"><slot /><slot name="footer" /></div>',
  },
}

const report = (over: Partial<StatusReport> = {}): StatusReport => ({
  id: 'r1',
  at: '2026-12-12T07:00:00Z',
  from: '2026-12-11T07:00:00Z',
  to: '2026-12-12T07:00:00Z',
  window: '24h',
  trigger: 'manual',
  title: 'Daily report: 2 things need attention',
  level: 'warn',
  sections: [
    {
      id: 'warnings',
      title: 'Warnings',
      level: 'warn',
      items: [
        {
          id: 'warnings.1',
          level: 'warn',
          text: 'Gateway wan is down',
          detail: 'probe: timeout after 3 s',
        },
      ],
    },
    {
      id: 'waf',
      title: 'Web Application Firewall',
      level: 'info',
      items: [
        { id: 'waf.1', level: 'info', text: 'Blocked 1240 requests' },
        { id: 'waf.2', level: 'info', text: 'The busiest client made 810 of them' },
      ],
      more: 3,
    },
    { id: 'drives', title: 'Drives', level: 'ok', items: [] },
  ],
  attention: ['warnings.1', 'waf.2'],
  ...over,
})

const summarised = (over: Partial<StatusReport['summary'] & object> = {}): StatusReport =>
  report({
    summary: {
      state: 'ok',
      model: 'acme/model-a',
      headline: 'One gateway needs a look',
      text: 'GW_1 was down for a while. The rest is quiet.',
      picks: [{ item: 'warnings.1', why: 'The line was down and nobody was told.' }],
      ...over,
    },
  })

const settings = (over: Partial<AiSettingsReply> = {}): AiSettingsReply => ({
  enabled: true,
  ready: true,
  reportReady: true,
  model: 'acme/model-a',
  host: 'api.example.com',
  ...over,
})

const outgoing = (over: Partial<ReportOutgoing> = {}): ReportOutgoing => ({
  system: 'You write short summaries of a router status report.',
  user: 'window: 24 hours\n[uplinks.1 warn] gateway GW_1 went down 3 times',
  hash: 'h1',
  ...over,
})

async function open(role: string, r: StatusReport = report(), ready = true) {
  useAuthStore().user = sessionOf({ username: 'u', role })
  vi.mocked(api.ai.settings).mockResolvedValue(settings({ reportReady: ready }))
  const wrapper = mount(ReportDialog, {
    props: {
      open: false,
      report: r,
      'onUpdate:open': (v: boolean) => void wrapper.setProps({ open: v }),
    },
    global: { stubs },
  })
  await wrapper.setProps({ open: true })
  await flushPromises()
  return wrapper
}

const button = (w: VueWrapper, label: string) =>
  must(w.findAll('button').find((b) => b.text() === label))
const hasButton = (w: VueWrapper, label: string) =>
  w.findAll('button').some((b) => b.text() === label)
const headings = (w: VueWrapper) => w.findAll('h3').map((h) => h.text().replace(/\s+/g, ' '))

describe('ReportDialog', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.resetAllMocks()
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  it('shows what needs attention first, then every section', async () => {
    const w = await open('viewer')
    expect(w.get('[data-title]').attributes('data-title')).toBe('Status Report')
    expect(w.text()).toContain('Daily report: 2 things need attention')
    expect(headings(w)).toEqual([
      'Needs Attention',
      'Warnings attention',
      'Web Application Firewall info',
      'Drives ok',
    ])
    const attention = w.get('section[aria-label="Needs Attention"]')
    expect(attention.findAll('li').map((li) => li.attributes('data-item'))).toEqual([
      'warnings.1',
      'waf.2',
    ])
    expect(attention.text()).toContain('Gateway wan is down')
    expect(attention.text()).toContain('probe: timeout after 3 s')
    expect(w.get('[data-section=waf]').text()).toContain('Blocked 1240 requests')
    expect(w.get('[data-section=waf]').text()).toContain('and 3 more')
    expect(w.get('[data-section=drives]').text()).toContain('Nothing to report.')
  })

  it('says the window and when it was built, and who ran it when the router says', async () => {
    const w = await open('admin', report({ by: 'alice' }))
    const description = must(w.get('[data-description]').attributes('data-description'))
    expect(description).toContain(new Date('2026-12-11T07:00:00Z').toLocaleString())
    expect(description).toContain('run by alice')
    const bare = await open('admin')
    expect(bare.get('[data-description]').attributes('data-description')).not.toContain('run by')
  })

  it('shows no line of a report that no section holds, and no attention list when it is empty', async () => {
    const w = await open('viewer', report({ attention: ['gone.1'] }))
    expect(headings(w)[0]).toBe('Warnings attention')
    expect(w.find('section[aria-label="Needs Attention"]').exists()).toBe(false)
  })

  // Nothing in a report is markup, whoever wrote it: a name an admin chose, an error, a model.
  it('shows every string as text and never as markup', async () => {
    const hostile = '<img src=x onerror=alert(1)><b>bold</b>'
    const r = summarised({
      headline: hostile,
      text: hostile,
      picks: [{ item: 'waf.1', why: hostile }],
    })
    r.title = hostile
    const section = must(r.sections?.[0])
    section.title = hostile
    must(section.items?.[0]).text = hostile
    must(section.items?.[0]).detail = hostile
    r.attention = ['warnings.1', 'waf.1']
    const w = await open('viewer', r)
    expect(w.find('img').exists()).toBe(false)
    expect(w.find('b').exists()).toBe(false)
    expect(w.text()).toContain(hostile)
    expect(w.html()).not.toContain('<img')
  })

  describe('with a summary', () => {
    it('labels it as written by the model, with the model id, and shows it as text', async () => {
      const w = await open('viewer', summarised())
      const block = w.get('section[data-summary]')
      expect(block.get('h3').text()).toBe('AI Summary')
      expect(block.text()).toContain('Written by the model acme/model-a.')
      expect(block.text()).toContain('The figures are in the lines below, written by Ostiole.')
      expect(block.text()).toContain('One gateway needs a look')
      expect(block.text()).toContain('GW_1 was down for a while. The rest is quiet.')
    })

    it('shows a pick beside the line of the item it names, which code wrote', async () => {
      const w = await open('viewer', summarised())
      const item = w.get('section[aria-label="Needs Attention"] [data-item="warnings.1"]')
      expect(item.text()).toContain('Gateway wan is down')
      expect(item.text()).toContain('The model says: The line was down and nobody was told.')
      const other = w.get('section[aria-label="Needs Attention"] [data-item="waf.2"]')
      expect(other.text()).not.toContain('The model says')
    })

    // The prose can fail the router's checks while a pick passes: no card with a label over nothing.
    it('draws no summary card when the prose is gone, and keeps the pick beside its line', async () => {
      const w = await open('viewer', summarised({ headline: '', text: '' }))
      expect(w.find('[data-summary]').exists()).toBe(false)
      expect(w.text()).not.toContain('Written by the model')
      expect(w.text()).not.toContain('AI Summary')
      expect(w.text()).toContain('The model says: The line was down and nobody was told.')
      const headline = await open('viewer', summarised({ text: '' }))
      expect(headline.get('[data-summary]').text()).toContain('One gateway needs a look')
      const text = await open('viewer', summarised({ headline: '' }))
      expect(text.get('[data-summary]').text()).toContain('GW_1 was down for a while.')
    })

    it('says nothing of the model while there is no summary, and ignores picks of a failed one', async () => {
      const w = await open('viewer', report())
      expect(w.find('[data-summary]').exists()).toBe(false)
      expect(w.text()).not.toContain('The model says')
      const failed = await open(
        'viewer',
        report({
          summary: {
            state: 'failed',
            reason: 'timeout',
            picks: [{ item: 'waf.2', why: 'should not show' }],
          },
        }),
      )
      expect(failed.text()).not.toContain('should not show')
      expect(failed.find('[data-summary]').exists()).toBe(false)
    })

    it('offers no second summary once one was made', async () => {
      const w = await open('admin', summarised())
      expect(hasButton(w, 'Summarise with AI')).toBe(false)
      expect(hasButton(w, 'Show what will be sent')).toBe(false)
    })
  })

  describe('who is offered a summary', () => {
    it('is no viewer, who is not even asked about the settings', async () => {
      const w = await open('viewer')
      expect(hasButton(w, 'Summarise with AI')).toBe(false)
      expect(hasButton(w, 'Show what will be sent')).toBe(false)
      expect(api.ai.settings).not.toHaveBeenCalled()
      expect(hasButton(w, 'Close')).toBe(true)
    })

    it.each(['operator', 'admin'])(
      'is %s, once the router says summaries are in effect',
      async (role) => {
        const w = await open(role)
        expect(api.ai.settings).toHaveBeenCalledTimes(1)
        expect(hasButton(w, 'Summarise with AI')).toBe(true)
        expect(hasButton(w, 'Show what will be sent')).toBe(true)
        expect(w.text()).toContain('A summary is sent to api.example.com.')
      },
    )

    it('is nobody while the router says summaries are not in effect', async () => {
      const w = await open('admin', report(), false)
      expect(hasButton(w, 'Summarise with AI')).toBe(false)
      expect(hasButton(w, 'Show what will be sent')).toBe(false)
    })

    it('is nobody when the settings cannot be read', async () => {
      useAuthStore().user = sessionOf({ username: 'u', role: 'admin' })
      vi.mocked(api.ai.settings).mockRejectedValue(new Error('unavailable'))
      const w = mount(ReportDialog, {
        props: { open: false, report: report() },
        global: { stubs },
      })
      await w.setProps({ open: true })
      await flushPromises()
      expect(hasButton(w, 'Summarise with AI')).toBe(false)
    })

    it('calls nothing when it opens, only when asked', async () => {
      await open('admin')
      expect(api.reports.outgoing).not.toHaveBeenCalled()
      expect(api.reports.summarise).not.toHaveBeenCalled()
    })
  })

  describe('what is sent', () => {
    it('reads the exact text on request, as text, and hides it again', async () => {
      vi.mocked(api.reports.outgoing).mockResolvedValue(
        outgoing({ user: '[waf.1 info] <b>blocked</b> 1240 requests' }),
      )
      const w = await open('operator')
      await button(w, 'Show what will be sent').trigger('click')
      await flushPromises()
      expect(api.reports.outgoing).toHaveBeenCalledWith('r1')
      expect(w.get('#report-sent-system').text()).toBe(
        'You write short summaries of a router status report.',
      )
      expect(w.get('#report-sent-user').text()).toBe('[waf.1 info] <b>blocked</b> 1240 requests')
      expect(w.find('#report-sent-user b').exists()).toBe(false)
      expect(api.reports.summarise).not.toHaveBeenCalled()
      await button(w, 'Hide it').trigger('click')
      expect(w.find('#report-sent-user').exists()).toBe(false)
    })

    it('shows a failed read, and sends nothing', async () => {
      vi.mocked(api.reports.outgoing).mockRejectedValue(new Error('that report is gone'))
      const w = await open('operator')
      await button(w, 'Show what will be sent').trigger('click')
      await flushPromises()
      expect(w.get('[role=alert]').text()).toBe('that report is gone')
      expect(api.reports.summarise).not.toHaveBeenCalled()
    })
  })

  describe('Summarise with AI', () => {
    it('sends the hash of the text that was read, and shows the summary that comes back', async () => {
      vi.mocked(api.reports.outgoing).mockResolvedValue(outgoing({ hash: 'abc' }))
      vi.mocked(api.reports.summarise).mockResolvedValue(summarised())
      const w = await open('operator')
      await button(w, 'Show what will be sent').trigger('click')
      await flushPromises()
      await button(w, 'Summarise with AI').trigger('click')
      await flushPromises()
      expect(api.reports.summarise).toHaveBeenCalledWith('r1', 'abc', expect.any(AbortSignal))
      expect(w.get('section[data-summary]').text()).toContain('One gateway needs a look')
      expect(w.emitted('summarised')).toHaveLength(1)
      expect(w.find('#report-sent-user').exists()).toBe(false)
      expect(hasButton(w, 'Summarise with AI')).toBe(false)
    })

    it('sends no hash when the text was not read first', async () => {
      vi.mocked(api.reports.summarise).mockResolvedValue(summarised())
      const w = await open('admin')
      await button(w, 'Summarise with AI').trigger('click')
      await flushPromises()
      expect(api.reports.summarise).toHaveBeenCalledWith('r1', undefined, expect.any(AbortSignal))
    })

    it('shows the new text when what would be sent has changed, and sends nothing more', async () => {
      const stale = new ApiError(409, 'the text changed', [], 'stale_preview')
      stale.body = {
        error: 'the text changed',
        code: 'stale_preview',
        preview: outgoing({ hash: 'new' }),
      }
      vi.mocked(api.reports.outgoing).mockResolvedValue(outgoing({ hash: 'old' }))
      vi.mocked(api.reports.summarise).mockRejectedValueOnce(stale)
      const w = await open('operator')
      await button(w, 'Show what will be sent').trigger('click')
      await flushPromises()
      await button(w, 'Summarise with AI').trigger('click')
      await flushPromises()
      expect(w.text()).toContain('What would be sent changed since you read it.')
      expect(w.find('[role=alert]').exists()).toBe(false)
      expect(api.reports.summarise).toHaveBeenCalledTimes(1)

      vi.mocked(api.reports.summarise).mockResolvedValue(summarised())
      await button(w, 'Summarise with AI').trigger('click')
      await flushPromises()
      expect(api.reports.summarise).toHaveBeenLastCalledWith('r1', 'new', expect.any(AbortSignal))
    })

    it('keeps the plain report and says why when the summary failed, and tries again on request', async () => {
      const failed = report({ summary: { state: 'failed', reason: 'timeout' } })
      vi.mocked(api.reports.summarise).mockResolvedValueOnce(failed)
      const w = await open('admin')
      await button(w, 'Summarise with AI').trigger('click')
      await flushPromises()
      expect(w.get('[data-summary-failed]').text()).toBe(
        'The summary could not be made. The endpoint did not answer in time. The report below is complete without it.',
      )
      expect(w.get('[data-section=waf]').text()).toContain('Blocked 1240 requests')
      expect(hasButton(w, 'Summarise with AI')).toBe(false)

      vi.mocked(api.reports.summarise).mockResolvedValue(summarised())
      await button(w, 'Try again').trigger('click')
      await flushPromises()
      expect(w.find('[data-summary-failed]').exists()).toBe(false)
      expect(w.get('section[data-summary]').text()).toContain('One gateway needs a look')
    })

    it.each([
      ['report_ai_off', 409, 'Status report summaries are turned off.'],
      ['ai_off', 409, 'The AI assistant is turned off.'],
      ['summary_busy', 429, 'A summary of this report is already being made.'],
    ])('says what a refusal with %s means', async (code, status, text) => {
      vi.mocked(api.reports.summarise).mockRejectedValue(new ApiError(status, 'x', [], code))
      const w = await open('admin')
      await button(w, 'Summarise with AI').trigger('click')
      await flushPromises()
      expect(w.get('[role=alert]').text()).toContain(text)
      expect(hasButton(w, 'Summarise with AI')).toBe(true)
    })

    it('shows the words of a failure that is not a refusal', async () => {
      vi.mocked(api.reports.summarise).mockRejectedValue(new Error('network down'))
      const w = await open('admin')
      await button(w, 'Summarise with AI').trigger('click')
      await flushPromises()
      expect(w.get('[role=alert]').text()).toBe('network down')
    })

    it('can be stopped, and says the endpoint may still bill it', async () => {
      let signal: AbortSignal | undefined
      vi.mocked(api.reports.summarise).mockImplementation(
        (_id, _hash, s) =>
          new Promise((_, reject) => {
            signal = s
            s?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')))
          }),
      )
      const w = await open('admin')
      await button(w, 'Summarise with AI').trigger('click')
      expect(button(w, 'Summarising…').attributes('disabled')).toBeDefined()
      expect(hasButton(w, 'Close')).toBe(false)
      await button(w, 'Stop').trigger('click')
      await flushPromises()
      expect(signal?.aborted).toBe(true)
      expect(w.text()).toContain('Stopped. The endpoint may still finish this request and bill it.')
      expect(w.find('[role=alert]').exists()).toBe(false)
      expect(hasButton(w, 'Summarise with AI')).toBe(true)
    })

    it('ends the request when the dialog closes', async () => {
      let signal: AbortSignal | undefined
      vi.mocked(api.reports.summarise).mockImplementation((_id, _hash, s) => {
        signal = s
        return new Promise(() => {})
      })
      const w = await open('admin')
      await button(w, 'Summarise with AI').trigger('click')
      await w.setProps({ open: false })
      expect(signal?.aborted).toBe(true)
    })

    it('says a slow model is being waited for, after ten seconds', async () => {
      vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval', 'Date'] })
      vi.mocked(api.reports.summarise).mockReturnValue(new Promise(() => {}))
      const w = await open('admin')
      await button(w, 'Summarise with AI').trigger('click')
      await vi.advanceTimersByTimeAsync(9_000)
      expect(w.text()).not.toContain('Waiting for')
      await vi.advanceTimersByTimeAsync(3_000)
      expect(w.text()).toContain(
        'Waiting for api.example.com, 0:12. A slow model can take up to 90 seconds.',
      )
    })
  })

  it('shows a report it is given later, and forgets what was read of the last', async () => {
    vi.mocked(api.reports.outgoing).mockResolvedValue(outgoing())
    const w = await open('admin')
    await button(w, 'Show what will be sent').trigger('click')
    await flushPromises()
    expect(w.find('#report-sent-user').exists()).toBe(true)
    await w.setProps({
      report: report({ id: 'r2', title: 'Daily report: all quiet', level: 'info' }),
    })
    expect(w.text()).toContain('Daily report: all quiet')
    expect(w.find('#report-sent-user').exists()).toBe(false)
  })
})
