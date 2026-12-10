import { mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it } from 'vitest'

import type { Config, OutboundRule } from '@/lib/types.gen'
import { useConfigStore } from '@/stores/config'
import { emptyConfig, must } from '@/test/fixtures'
import OutboundDialog from '@/views/firewall/OutboundDialog.vue'

const stubs = {
  AppDialog: {
    props: ['open', 'title', 'description'],
    template: '<div><slot /><slot name="footer" /></div>',
  },
}

function open(rule: OutboundRule | null, prefill: OutboundRule | null = null) {
  const config = useConfigStore()
  const cfg: Config = {
    ...emptyConfig(),
    zones: [{ name: 'lan' }, { name: 'wan', external: true }],
    nat: { outbound: { mode: 'hybrid', rules: rule ? [rule] : [] } },
  }
  config.saved = cfg
  config.replaceDraft(cfg)
  const wrapper = mount(OutboundDialog, {
    props: {
      open: true,
      rule: rule ? must(config.nat.outbound.rules)[0] : null,
      prefill,
    },
    global: { stubs },
  })
  return { wrapper, config }
}

const outbound = (extra?: Partial<OutboundRule>): OutboundRule => ({
  id: 'nat1',
  enabled: true,
  zone: 'wan',
  ...extra,
})

describe('OutboundDialog prefill', () => {
  beforeEach(() => setActivePinia(createPinia()))

  it('adds exactly the value it was given, under a new id', async () => {
    const value = outbound({
      id: 'from-model',
      description: 'Guests leave as one address',
      source: ['192.0.2.0/24', '198.51.100.0/24'],
      destination: ['203.0.113.0/24'],
      address: '203.0.113.5',
    })
    const { wrapper, config } = open(null, value)
    expect(wrapper.get<HTMLTextAreaElement>('#nat-source').element.value).toBe(
      '192.0.2.0/24\n198.51.100.0/24',
    )
    await wrapper.get('form').trigger('submit')
    const added = must(config.nat.outbound.rules)
    expect(added).toHaveLength(1)
    expect(must(added[0]).id).toMatch(/^nat/)
    expect(must(added[0]).id).not.toBe('from-model')
    expect({ ...must(added[0]), id: '' }).toEqual({ ...value, id: '' })
    expect(config.dirty).toBe(true)
  })

  it('adds a rule that does not translate, and one that holds only a zone', async () => {
    for (const value of [outbound({ source: ['192.0.2.0/24'], noNat: true }), outbound()]) {
      setActivePinia(createPinia())
      const { wrapper, config } = open(null, value)
      await wrapper.get('form').trigger('submit')
      expect({ ...must(must(config.nat.outbound.rules)[0]), id: '' }).toEqual({
        ...value,
        id: '',
      })
    }
  })

  it('changes nothing on Cancel', async () => {
    const { wrapper, config } = open(null, outbound())
    await wrapper.get('.btn-secondary').trigger('click')
    expect(config.nat.outbound.rules ?? []).toEqual([])
    expect(config.dirty).toBe(false)
  })

  it('opens an existing rule as before, and an untouched save leaves the draft alone', async () => {
    const { wrapper, config } = open(
      outbound({ description: 'kept', source: ['192.0.2.0/24'] }),
      outbound({ id: 'nat9', description: 'offered' }),
    )
    expect(wrapper.get<HTMLInputElement>('#nat-desc').element.value).toBe('kept')
    await wrapper.get('form').trigger('submit')
    expect(config.dirty).toBe(false)
  })

  it('says what it saved', async () => {
    const { wrapper } = open(null, outbound({ description: 'Guests' }))
    await wrapper.get('form').trigger('submit')
    expect(must(wrapper.emitted('saved')?.[0])[0]).toMatchObject({
      description: 'Guests',
      zone: 'wan',
    })
  })
})
