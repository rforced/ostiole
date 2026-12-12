import { describe, expect, it } from 'vitest'

import { attentionOf, formatDay, itemsById, type StatusReport } from '@/lib/report'

const report = (over: Partial<StatusReport> = {}): StatusReport => ({
  id: 'r1',
  at: '2026-12-12T07:00:00Z',
  from: '2026-12-11T07:00:00Z',
  to: '2026-12-12T07:00:00Z',
  window: '24h',
  trigger: 'daily',
  title: 'Daily report: all quiet',
  level: 'info',
  sections: [
    {
      id: 'waf',
      title: 'Web Application Firewall',
      level: 'info',
      items: [
        { id: 'waf.1', level: 'info', text: 'Blocked 1240 requests' },
        { id: 'waf.2', level: 'warn', text: 'The busiest client made 810 of them' },
      ],
    },
    { id: 'drives', title: 'Drives', level: 'ok', items: null },
  ],
  attention: ['waf.2', 'waf.1', 'gone.1'],
  ...over,
})

describe('itemsById', () => {
  it('finds an item in any section, and holds none for a section with no items', () => {
    const items = itemsById(report())
    expect([...items.keys()]).toEqual(['waf.1', 'waf.2'])
    expect(items.get('waf.1')?.text).toBe('Blocked 1240 requests')
    expect(itemsById(report({ sections: null })).size).toBe(0)
  })
})

describe('attentionOf', () => {
  it('lists the items in the router order and leaves out an id no section holds', () => {
    expect(attentionOf(report()).map((a) => a.item.id)).toEqual(['waf.2', 'waf.1'])
    expect(attentionOf(report({ attention: null }))).toEqual([])
  })

  it('carries what the model said of an item it picked, and only from a summary that worked', () => {
    const summary = {
      state: 'ok' as const,
      picks: [{ item: 'waf.2', why: 'One client stands out.' }],
    }
    expect(attentionOf(report({ summary })).map((a) => a.why)).toEqual([
      'One client stands out.',
      '',
    ])
    expect(
      attentionOf(report({ summary: { ...summary, state: 'failed' } })).map((a) => a.why),
    ).toEqual(['', ''])
    expect(attentionOf(report({ summary: null })).map((a) => a.why)).toEqual(['', ''])
  })
})

describe('formatDay', () => {
  it('writes a calendar day in the browser words, the same day whatever the zone', () => {
    expect(formatDay('2027-03-28')).toBe(
      new Date(2027, 2, 28).toLocaleDateString(undefined, { dateStyle: 'long' }),
    )
  })

  it('leaves what is not a day as it is', () => {
    expect(formatDay('soon')).toBe('soon')
    expect(formatDay('2027-03-28T01:00:00Z')).toBe('2027-03-28T01:00:00Z')
  })
})
