import { mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it } from 'vitest'

import type { Config, PortForward } from '@/lib/types.gen'
import { useConfigStore } from '@/stores/config'
import { emptyConfig, iface, must } from '@/test/fixtures'
import PortForwardDialog from '@/views/firewall/PortForwardDialog.vue'

const stubs = {
  AppDialog: {
    props: ['open', 'title', 'description'],
    template: '<div><slot /><slot name="footer" /></div>',
  },
}

function open(forward: PortForward | null, prefill: PortForward | null = null) {
  const config = useConfigStore()
  const cfg: Config = {
    ...emptyConfig(),
    zones: [{ name: 'lan' }, { name: 'wan', external: true }],
    interfaces: [
      iface({
        name: 'eth0',
        zone: 'wan',
        enabled: true,
        shaping: { download: 1e8 },
      }),
    ],
    nat: {
      outbound: { mode: 'automatic' },
      portForwards: forward ? [forward] : [],
    },
  }
  config.saved = cfg
  config.replaceDraft(cfg)
  const wrapper = mount(PortForwardDialog, {
    props: {
      open: true,
      forward: forward ? must(config.nat.portForwards)[0] : null,
      prefill,
    },
    global: { stubs },
  })
  return { wrapper, config }
}

const forward = (extra?: Partial<PortForward>): PortForward => ({
  id: 'pf1',
  enabled: true,
  zone: 'wan',
  protocol: 'tcp',
  ports: ['443'],
  target: '192.0.2.10',
  ...extra,
})

describe('PortForwardDialog prefill', () => {
  beforeEach(() => setActivePinia(createPinia()))

  it('adds exactly the value it was given, under a new id', async () => {
    const value = forward({
      id: 'from-model',
      description: 'Web server',
      protocol: 'tcp+udp',
      ports: ['443', '27015-27020'],
      targetPort: '8443',
      reflection: true,
      priority: 'high',
    })
    const { wrapper, config } = open(null, value)
    expect(wrapper.get<HTMLInputElement>('#pf-ports').element.value).toBe('443, 27015-27020')
    await wrapper.get('form').trigger('submit')
    const added = must(config.nat.portForwards)
    expect(added).toHaveLength(1)
    expect(must(added[0]).id).toMatch(/^pf/)
    expect(must(added[0]).id).not.toBe('from-model')
    expect({ ...must(added[0]), id: '' }).toEqual({ ...value, id: '' })
    expect(config.dirty).toBe(true)
  })

  it('adds a plain forward without writing the fields it left out', async () => {
    const value = forward({ enabled: false })
    const { wrapper, config } = open(null, value)
    await wrapper.get('form').trigger('submit')
    expect({ ...must(must(config.nat.portForwards)[0]), id: '' }).toEqual({
      ...value,
      id: '',
    })
  })

  it('changes nothing on Cancel', async () => {
    const { wrapper, config } = open(null, forward())
    await wrapper.get('.btn-secondary').trigger('click')
    expect(config.nat.portForwards ?? []).toEqual([])
    expect(config.dirty).toBe(false)
  })

  it('opens an existing forward as before, and an untouched save leaves the draft alone', async () => {
    const { wrapper, config } = open(
      forward({ description: 'kept', targetPort: '8443' }),
      forward({ id: 'pf9', description: 'offered' }),
    )
    expect(wrapper.get<HTMLInputElement>('#pf-desc').element.value).toBe('kept')
    await wrapper.get('form').trigger('submit')
    expect(config.dirty).toBe(false)
  })

  it('says what it saved', async () => {
    const { wrapper } = open(null, forward({ description: 'Web' }))
    await wrapper.get('form').trigger('submit')
    expect(must(wrapper.emitted('saved')?.[0])[0]).toMatchObject({
      description: 'Web',
      ports: ['443'],
    })
  })
})
