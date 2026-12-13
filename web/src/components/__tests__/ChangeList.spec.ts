import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'

import ChangeList from '@/components/ChangeList.vue'

const items = (n: number, prefix = 'rules') =>
  Array.from({ length: n }, (_, i) => ({
    path: `${prefix}[r${i + 1}]`,
    kind: 'added',
    after: `v${i + 1}`,
  }))

describe('ChangeList', () => {
  it('shows the rest of a cut list on click and resets when changes changes', async () => {
    const w = mount(ChangeList, { props: { changes: items(5), limit: 2 } })
    expect(w.text()).toContain('rules[r1]')
    expect(w.text()).toContain('rules[r2]')
    expect(w.text()).not.toContain('rules[r3]')
    expect(w.get('button').text()).toBe('Show 3 more')

    await w.get('button').trigger('click')
    expect(w.text()).toContain('rules[r3]')
    expect(w.text()).toContain('rules[r5]')
    expect(w.findAll('button')).toHaveLength(0)

    await w.setProps({ changes: items(4, 'aliases') })
    expect(w.text()).toContain('aliases[r2]')
    expect(w.text()).not.toContain('aliases[r3]')
    expect(w.get('button').text()).toBe('Show 2 more')
  })

  it('moves focus to the first line the button showed', async () => {
    const w = mount(ChangeList, { props: { changes: items(5), limit: 2 }, attachTo: document.body })
    await w.get('button').trigger('click')
    await new Promise((r) => setTimeout(r))
    expect(document.activeElement).toBe(w.findAll('li')[2]?.element)
    w.unmount()
  })

  it('keeps more as a plain line before and after expanding the cut list', async () => {
    const w = mount(ChangeList, {
      props: { changes: items(4), limit: 2, more: 5 },
    })
    expect(w.findAll('button').map((b) => b.text())).toEqual(['Show 2 more'])
    const before = w.findAll('li')
    expect(before.at(-1)?.text()).toBe('and 5 more')
    expect(before.at(-1)?.find('button').exists()).toBe(false)

    await w.get('button').trigger('click')
    expect(w.findAll('button')).toHaveLength(0)
    const after = w.findAll('li')
    expect(after).toHaveLength(5)
    expect(after.at(-1)?.text()).toBe('and 5 more')
    expect(after.at(-1)?.find('button').exists()).toBe(false)
  })

  it('shows only paths with bare: no mark and no value', () => {
    const w = mount(ChangeList, {
      props: {
        bare: true,
        changes: [
          {
            path: 'interfaces[wg0].wireguard.privateKey',
            kind: 'removed',
            before: 'old',
          },
          {
            path: 'crons[notify].args[1]',
            kind: 'changed',
            before: 'old',
            after: 'new',
          },
          { path: 'notifications.webhook', kind: 'added', after: 'new' },
        ],
      },
    })
    expect(w.findAll('li').map((li) => li.text())).toEqual([
      'interfaces[wg0].wireguard.privateKey',
      'crons[notify].args[1]',
      'notifications.webhook',
    ])
    expect(w.findAll('[aria-hidden="true"]')).toHaveLength(0)
  })
})
