import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'

import type { StatusReport } from '@/lib/report'
import { must } from '@/test/fixtures'
import ReportDialog from '@/views/dashboard/ReportDialog.vue'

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

async function open(r: StatusReport = report()) {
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

const headings = (w: VueWrapper) => w.findAll('h3').map((h) => h.text().replace(/\s+/g, ' '))

describe('ReportDialog', () => {
  it('shows what needs attention first, then every section', async () => {
    const w = await open()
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
    const w = await open(report({ by: 'alice' }))
    const description = must(w.get('[data-description]').attributes('data-description'))
    expect(description).toContain(new Date('2026-12-11T07:00:00Z').toLocaleString())
    expect(description).toContain('run by alice')
    const bare = await open()
    expect(bare.get('[data-description]').attributes('data-description')).not.toContain('run by')
  })

  it('shows no line of a report that no section holds, and no attention list when it is empty', async () => {
    const w = await open(report({ attention: ['gone.1'] }))
    expect(headings(w)[0]).toBe('Warnings attention')
    expect(w.find('section[aria-label="Needs Attention"]').exists()).toBe(false)
  })

  // Nothing in a report is markup, whoever wrote it: a name an admin chose, an error, a model.
  it('shows every string as text and never as markup', async () => {
    const hostile = '<img src=x onerror=alert(1)><b>bold</b>'
    const r = report()
    r.title = hostile
    const section = must(r.sections?.[0])
    section.title = hostile
    must(section.items?.[0]).text = hostile
    must(section.items?.[0]).detail = hostile
    const w = await open(r)
    expect(w.find('img').exists()).toBe(false)
    expect(w.find('b').exists()).toBe(false)
    expect(w.text()).toContain(hostile)
    expect(w.html()).not.toContain('<img')
  })

  it('shows a report it is given later', async () => {
    const w = await open()
    await w.setProps({
      report: report({ id: 'r2', title: 'Daily report: all quiet', level: 'info' }),
    })
    expect(w.text()).toContain('Daily report: all quiet')
  })
})
