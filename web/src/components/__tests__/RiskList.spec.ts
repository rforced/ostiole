import { mount, RouterLinkStub } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it } from 'vitest'

import RiskList from '@/components/RiskList.vue'
import { NOT_CHECKED } from '@/lib/risks'
import type { Risk } from '@/lib/types.gen'
import { useConfigStore } from '@/stores/config'
import { emptyConfig, rule } from '@/test/fixtures'

const risk = (over: Partial<Risk> = {}): Risk => ({
  kind: 'rule',
  id: 'r1',
  zone: 'wan',
  codes: ['opens_wan'],
  text: 'Rule r1 lets traffic in.',
  ...over,
})

function mountList(props: {
  risks?: Risk[]
  state?: 'ready' | 'reading' | 'failed'
  error?: string
}) {
  setActivePinia(createPinia())
  const config = useConfigStore()
  const cfg = {
    ...emptyConfig(),
    zones: [{ name: 'wan', external: true }],
    rules: [rule({ id: 'r1', zone: 'wan' })],
    nat: { ...emptyConfig().nat, oneToOne: [{ id: 'n1' }] },
  } as ReturnType<typeof emptyConfig>
  config.saved = cfg
  config.replaceDraft(cfg)
  return mount(RiskList, {
    props,
    global: { stubs: { RouterLink: RouterLinkStub } },
  })
}

describe('RiskList', () => {
  beforeEach(() => setActivePinia(createPinia()))

  it('names a risk by its codes, its sentence and the item it is about', () => {
    const w = mountList({
      state: 'ready',
      risks: [risk({ codes: ['opens_wan', 'any_to_any'] })],
    })
    const row = w.get('[data-risk]')
    expect(row.attributes('data-codes')).toBe('opens_wan any_to_any')
    expect(row.findAll('.badge').map((b) => b.text())).toEqual(['Opens the WAN', 'Any to any'])
    expect(row.text()).toContain('Rule r1 lets traffic in.')
    expect(w.findAllComponents(RouterLinkStub)[0]?.text()).toBe('Rule r1')
  })

  it('does not name an item twice: no label after a sentence for an item the draft lacks', () => {
    const w = mountList({
      state: 'ready',
      risks: [risk({ id: 'gone', text: 'Rule gone lets traffic in.' })],
    })
    const row = w.get('[data-risk]')
    expect(row.findAllComponents(RouterLinkStub)).toHaveLength(0)
    expect(row.text()).toMatch(/Rule gone lets traffic in\.$/)
  })

  it('tones each badge by its own code, not by the row', () => {
    const w = mountList({
      state: 'ready',
      risks: [risk({ codes: ['router_itself', 'opens'] })],
    })
    const badges = w.findAll('.badge')
    expect(badges.map((b) => b.text())).toEqual(['Reaches the router', 'Opens'])
    expect(badges[0]?.classes()).toContain('badge-warn')
    expect(badges[1]?.classes()).not.toContain('badge-warn')
  })

  it('draws a note as a plain badge and a warning in the warning tone', () => {
    const w = mountList({
      state: 'ready',
      risks: [risk(), risk({ id: 'r2', codes: ['closes'] })],
    })
    const badges = w.findAll('.badge')
    expect(badges[0]?.classes()).toContain('badge-warn')
    expect(badges[1]?.classes()).not.toContain('badge-warn')
  })

  it('leaves out the item for a risk that names none, and links a zone to the zones', () => {
    const w = mountList({
      state: 'ready',
      risks: [
        risk({ kind: 'upnp', id: '', zone: '', text: 'UPnP is on.' }),
        risk({
          kind: 'zone',
          id: 'wan',
          zone: 'wan',
          codes: ['may_lock_out'],
          text: 'Zone wan.',
        }),
      ],
    })
    const rows = w.findAll('[data-risk]')
    expect(rows[0]?.text()).toContain('May lock you out')
    expect(w.findAllComponents(RouterLinkStub)).toHaveLength(1)
    expect(w.findAllComponents(RouterLinkStub)[0]?.props('to')).toBe('/interfaces#zones')
  })

  it('links a service the draft opens to the WAN to its own page, under its own name', () => {
    const w = mountList({
      state: 'ready',
      risks: [
        risk({ kind: 'service', id: 'dns', zone: 'wan', text: 'DNS now answers in wan.' }),
        risk({ kind: 'service', id: 'ntp', zone: 'wan', text: 'NTP now answers in wan.' }),
        risk({ kind: 'service', id: 'other', zone: 'wan', text: 'Something now answers.' }),
      ],
    })
    const links = w.findAllComponents(RouterLinkStub)
    expect(links.map((l) => l.text())).toEqual(['DNS service', 'NTP service'])
    expect(links.map((l) => l.props('to'))).toEqual(['/services/dns', '/services/time'])
    expect(w.findAll('[data-risk]')[2]?.text()).toMatch(/Something now answers\.$/)
  })

  it('keeps the rows while the next read runs and says they are the last one', () => {
    const w = mountList({ state: 'reading', risks: [risk()] })
    expect(w.findAll('[data-risk]')).toHaveLength(1)
    expect(w.get('[data-checking]').text()).toBe(
      'Checking again. The list below is from before the last edit.',
    )
    expect(w.get('[data-checking]').attributes('aria-busy')).toBe('true')
  })

  it('waits for the first read, and says nothing is wrong only after it', () => {
    expect(mountList({ state: 'reading' }).text()).toContain('Checking…')
    const done = mountList({ state: 'ready' })
    expect(done.text()).toContain('No risks found in this draft.')
    expect(done.text()).toContain(NOT_CHECKED)
  })

  it('shows the sentence of a failed read, and not the closing line', () => {
    const w = mountList({
      state: 'failed',
      error: 'The risks could not be read. Offline.',
    })
    expect(w.get('[role="alert"]').text()).toBe('The risks could not be read. Offline.')
    expect(w.text()).not.toContain(NOT_CHECKED)
  })
})
