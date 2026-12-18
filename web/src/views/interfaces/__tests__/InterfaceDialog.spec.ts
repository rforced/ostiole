import { mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it } from 'vitest'

import type { Interface, IPv4 } from '@/lib/types.gen'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { configOf, emptyConfig, must, sessionOf } from '@/test/fixtures'
import InterfaceDialog from '@/views/interfaces/InterfaceDialog.vue'

// The dialog itself teleports; the form inside it is what is under test.
const stubs = {
  AppDialog: {
    props: ['open', 'title', 'description'],
    template: '<div><slot /><slot name="footer" /></div>',
  },
  RouterLink: true,
}

function open(
  iface: Interface | null,
  links: { name: string; mtu?: number; kind?: string }[] = [],
) {
  const config = useConfigStore()
  config.replaceDraft(configOf({ version: 3, zones: [{ name: 'lan' }], interfaces: [], rules: [] }))
  const wrapper = mount(InterfaceDialog, {
    props: { open: true, iface, links },
    global: { stubs },
  })
  return { wrapper, config, mtu: wrapper.get<HTMLInputElement>('#if-mtu') }
}

const iface = (over: Partial<Interface> = {}): Interface => ({
  name: 'eth1',
  enabled: true,
  ipv4: { mode: 'none' },
  ipv6: { mode: 'none' },
  ...over,
})

describe('InterfaceDialog MTU', () => {
  beforeEach(() => setActivePinia(createPinia()))

  it('shows what the link is running at rather than 0', () => {
    const { mtu } = open(iface(), [{ name: 'eth1', kind: 'ethernet', mtu: 1500 }])
    expect(mtu.element.value).toBe('1500')
  })

  it('falls back to the Ethernet default when the link is not present yet', () => {
    const { mtu } = open(iface(), [])
    expect(mtu.element.value).toBe('1500')
  })

  it('keeps a configured MTU over the live one', () => {
    const { mtu } = open(iface({ mtu: 9000 }), [{ name: 'eth1', mtu: 1500 }])
    expect(mtu.element.value).toBe('9000')
  })

  // Saving the default has to leave the configuration alone: an explicit
  // 1500 and no MTU at all reach the kernel the same way, and the shorter
  // one is what every other interface already looks like.
  it('stores nothing when the MTU is left at the default', async () => {
    const { wrapper, config } = open(iface(), [{ name: 'eth1', mtu: 1500 }])
    await wrapper.get('form').trigger('submit')
    expect(must(config.findInterface('eth1')).mtu).toBeUndefined()
  })

  it('stores a value that differs from the default', async () => {
    const { wrapper, config, mtu } = open(iface(), [{ name: 'eth1', mtu: 1500 }])
    await mtu.setValue(9000)
    await wrapper.get('form').trigger('submit')
    expect(must(config.findInterface('eth1')).mtu).toBe(9000)
  })

  // A link already running a jumbo MTU nobody configured loses it on the
  // next reboot. The field is pre-filled with it, so saving pins it.
  it('pins an MTU the router is running but the configuration does not ask for', async () => {
    const { wrapper, config } = open(iface(), [{ name: 'eth1', mtu: 9000 }])
    expect(wrapper.text()).toContain('is running at 9000')
    await wrapper.get('form').trigger('submit')
    expect(must(config.findInterface('eth1')).mtu).toBe(9000)
  })

  it('takes the default of a VLAN from its parent', () => {
    const { mtu, wrapper } = open(iface({ name: 'eth1.10', vlan: { parent: 'eth1', id: 10 } }), [
      { name: 'eth1', mtu: 9000 },
      { name: 'eth1.10', mtu: 9000 },
    ])
    expect(mtu.element.value).toBe('9000')
    expect(wrapper.text()).toContain('inherited from eth1')
    // 9000 is the parent's MTU, so it is the default here rather than
    // drift worth warning about.
    expect(wrapper.text()).not.toContain('is running at')
  })
})

// Switching an interface on or off in an anti-lockout zone changes where
// the router is managed from, which is the admin's call.
describe('InterfaceDialog anti-lockout', () => {
  beforeEach(() => setActivePinia(createPinia()))

  function enabled(role: string, zone: string) {
    useAuthStore().user = sessionOf({ username: role, role })
    useConfigStore().replaceDraft({
      ...emptyConfig(),
      version: 12,
      zones: [{ name: 'lan', antiLockout: { enabled: true } }, { name: 'dmz' }],
      interfaces: [iface({ zone })],
    })
    const wrapper = mount(InterfaceDialog, {
      props: { open: true, iface: iface({ zone }) },
      global: { stubs },
    })
    return must(
      wrapper
        .findAll('input[type="checkbox"]')
        .find((i) => i.element.parentElement?.textContent?.trim().startsWith('Enabled')),
    )
  }

  it('keeps it from an operator', () => {
    expect(enabled('operator', 'lan').attributes('disabled')).toBeDefined()
  })

  it('leaves it to an operator in any other zone, and to an admin', () => {
    expect(enabled('operator', 'dmz').attributes('disabled')).toBeUndefined()
    expect(enabled('admin', 'lan').attributes('disabled')).toBeUndefined()
  })
})

describe('InterfaceDialog round trip', () => {
  beforeEach(() => setActivePinia(createPinia()))

  it('keeps a configured MTU that equals the default', async () => {
    const config = useConfigStore()
    const cfg = {
      ...emptyConfig(),
      version: 3,
      zones: [{ name: 'lan' }],
      interfaces: [iface({ zone: 'lan', mtu: 1500 })],
    }
    config.saved = cfg
    config.replaceDraft(cfg)
    const wrapper = mount(InterfaceDialog, {
      props: {
        open: true,
        iface: must(config.findInterface('eth1')),
        links: [{ name: 'eth1', mtu: 1500 }],
      },
      global: { stubs },
    })
    await wrapper.get('form').trigger('submit')
    expect(must(config.findInterface('eth1')).mtu).toBe(1500)
    expect(config.dirty).toBe(false)
  })
})

describe('InterfaceDialog vendor class', () => {
  beforeEach(() => setActivePinia(createPinia()))

  // eth1 is in the saved configuration, so submitting is a change to it.
  function edit(ipv4: IPv4) {
    const config = useConfigStore()
    const cfg = {
      ...emptyConfig(),
      version: 3,
      zones: [{ name: 'lan' }],
      interfaces: [iface({ zone: 'lan', ipv4 })],
    }
    config.saved = cfg
    config.replaceDraft(cfg)
    const wrapper = mount(InterfaceDialog, {
      props: { open: true, iface: must(config.findInterface('eth1')) },
      global: { stubs },
    })
    return { wrapper, config }
  }

  it('is offered on a DHCP interface', () => {
    const { wrapper } = edit({ mode: 'dhcp' })
    expect(wrapper.get('label[for="if-v4-vendor"]').text()).toBe('Vendor class')
    expect(wrapper.get<HTMLInputElement>('#if-v4-vendor').element.value).toBe('')
  })

  it.each(['none', 'static'] as const)('is not offered in %s mode', (mode) => {
    const { wrapper } = edit({ mode })
    expect(wrapper.find('#if-v4-vendor').exists()).toBe(false)
  })

  it('is written trimmed', async () => {
    const { wrapper, config } = edit({ mode: 'dhcp' })
    await wrapper.get<HTMLInputElement>('#if-v4-vendor').setValue('  acme-router ')
    await wrapper.get('form').trigger('submit')
    expect(must(config.findInterface('eth1')).ipv4.vendorClass).toBe('acme-router')
  })

  it.each(['', '   '])('is dropped when the field holds %j', async (value) => {
    const { wrapper, config } = edit({ mode: 'dhcp', vendorClass: 'acme-router' })
    await wrapper.get<HTMLInputElement>('#if-v4-vendor').setValue(value)
    await wrapper.get('form').trigger('submit')
    expect(must(config.findInterface('eth1')).ipv4).not.toHaveProperty('vendorClass')
  })

  it('is dropped when the interface stops being a DHCP client', async () => {
    const { wrapper, config } = edit({ mode: 'dhcp', vendorClass: 'acme-router' })
    await wrapper.get('#if-v4-mode').setValue('static')
    await wrapper.get('#if-v4-addr').setValue('192.0.2.1/24')
    await wrapper.get('form').trigger('submit')
    const { ipv4 } = must(config.findInterface('eth1'))
    expect(ipv4.mode).toBe('static')
    expect(ipv4).not.toHaveProperty('vendorClass')
  })

  it('shows a saved one and leaves the draft clean when nothing is touched', async () => {
    const { wrapper, config } = edit({ mode: 'dhcp', vendorClass: 'acme-router' })
    expect(wrapper.get<HTMLInputElement>('#if-v4-vendor').element.value).toBe('acme-router')
    await wrapper.get('form').trigger('submit')
    expect(config.dirty).toBe(false)
  })

  it('adds none to a DHCP interface without one when nothing is touched', async () => {
    const { wrapper, config } = edit({ mode: 'dhcp' })
    await wrapper.get('form').trigger('submit')
    expect(config.dirty).toBe(false)
  })
})

describe('InterfaceDialog IPv6 source check', () => {
  beforeEach(() => setActivePinia(createPinia()))

  // eth1 is in the saved configuration, so submitting is a change to it.
  function edit(over: Partial<Interface> = {}, gateway = false) {
    const config = useConfigStore()
    const cfg = {
      ...emptyConfig(),
      version: 3,
      zones: [{ name: 'lan' }, { name: 'wan', external: true }],
      interfaces: [
        iface({ zone: 'lan', ipv6: { mode: 'static', address: '2001:db8:1::1/64' }, ...over }),
      ],
      ...(gateway ? { gateways: [{ name: 'lan_gw', enabled: true, interface: 'eth1' }] } : {}),
    }
    config.saved = JSON.parse(JSON.stringify(cfg)) as typeof cfg
    config.replaceDraft(cfg)
    const wrapper = mount(InterfaceDialog, {
      props: { open: true, iface: must(config.findInterface('eth1')) },
      global: { stubs },
    })
    return { wrapper, config }
  }

  it('is on for an inside interface the router numbers, and an untouched save keeps the draft', async () => {
    const { wrapper, config } = edit()
    expect(wrapper.get<HTMLInputElement>('#if-ipv6-source').element.checked).toBe(true)
    await wrapper.get('form').trigger('submit')
    expect(config.dirty).toBe(false)
  })

  it('is written only when switched off', async () => {
    const { wrapper, config } = edit()
    await wrapper.get('#if-ipv6-source').setValue(false)
    await wrapper.get('form').trigger('submit')
    expect(must(config.findInterface('eth1')).allowUnroutedIPv6).toBe(true)
  })

  it('is dropped when switched back on', async () => {
    const { wrapper, config } = edit({ allowUnroutedIPv6: true })
    await wrapper.get('#if-ipv6-source').setValue(true)
    await wrapper.get('form').trigger('submit')
    expect(must(config.findInterface('eth1'))).not.toHaveProperty('allowUnroutedIPv6')
  })

  it.each([
    ['an external zone', { zone: 'wan' }, false],
    ['SLAAC', { ipv6: { mode: 'slaac' } }, false],
    ['a gateway link', {}, true],
  ] as const)('is not offered on %s', (_, over, gateway) => {
    const { wrapper } = edit(over, gateway)
    expect(wrapper.find('#if-ipv6-source').exists()).toBe(false)
  })
})

describe('InterfaceDialog blockPrivate on anti-lockout zone', () => {
  beforeEach(() => setActivePinia(createPinia()))

  it('warns when blocking private sources on an external anti-lockout zone', () => {
    useAuthStore().user = sessionOf({ username: 'admin', role: 'admin' })
    const wan = iface({ name: 'eth0', zone: 'wan', blockPrivate: true })
    useConfigStore().replaceDraft({
      ...emptyConfig(),
      version: 16,
      zones: [{ name: 'wan', external: true, antiLockout: { enabled: true } }],
      interfaces: [wan],
    })
    const wrapper = mount(InterfaceDialog, {
      props: { open: true, iface: wan },
      global: { stubs },
    })
    expect(wrapper.text()).toContain(
      'Zone wan has anti-lockout on, and blocking private sources runs ahead of it',
    )
  })
})

describe('InterfaceDialog IPv6 token', () => {
  beforeEach(() => setActivePinia(createPinia()))

  function edit(ipv6: Interface['ipv6']) {
    const config = useConfigStore()
    const cfg = {
      ...emptyConfig(),
      version: 3,
      zones: [{ name: 'lan' }],
      interfaces: [iface({ zone: 'lan', ipv6 })],
    }
    config.saved = JSON.parse(JSON.stringify(cfg)) as typeof cfg
    config.replaceDraft(cfg)
    const wrapper = mount(InterfaceDialog, {
      props: { open: true, iface: must(config.findInterface('eth1')) },
      global: { stubs },
    })
    return { wrapper, config }
  }

  it.each(['slaac', 'dhcp'] as const)('survives an untouched save in %s mode', async (mode) => {
    const { wrapper, config } = edit({ mode, token: 'eui64' })
    await wrapper.get('form').trigger('submit')
    expect(must(config.findInterface('eth1')).ipv6.token).toBe('eui64')
    expect(config.dirty).toBe(false)
  })

  it('is dropped when the interface leaves slaac and dhcp', async () => {
    const { wrapper, config } = edit({ mode: 'slaac', token: '::a:b:c:d' })
    await wrapper.get('#if-v6-mode').setValue('none')
    await wrapper.get('form').trigger('submit')
    const { ipv6 } = must(config.findInterface('eth1'))
    expect(ipv6.mode).toBe('none')
    expect(ipv6).not.toHaveProperty('token')
  })
})

describe('InterfaceDialog MAC address', () => {
  beforeEach(() => setActivePinia(createPinia()))

  function edit(over: Partial<Interface>) {
    const config = useConfigStore()
    const cfg = {
      ...emptyConfig(),
      version: 3,
      zones: [{ name: 'lan' }],
      interfaces: [iface({ zone: 'lan', ...over })],
    }
    config.saved = JSON.parse(JSON.stringify(cfg)) as typeof cfg
    config.replaceDraft(cfg)
    const wrapper = mount(InterfaceDialog, {
      props: { open: true, iface: must(config.findInterface('eth1')) },
      global: { stubs },
    })
    return { wrapper, config }
  }

  const shapes = {
    bridge: { bridge: { members: ['eth2'] } },
    bond: { bond: { members: ['eth2'], mode: 'active-backup' } },
  } satisfies Record<string, Partial<Interface>>

  it.each(Object.entries(shapes))(
    'keeps a %s pinned one on an untouched save',
    async (_, shape) => {
      const { wrapper, config } = edit({ ...shape, macAddress: '02:00:5e:00:53:01' })
      await wrapper.get('form').trigger('submit')
      expect(must(config.findInterface('eth1')).macAddress).toBe('02:00:5e:00:53:01')
      expect(config.dirty).toBe(false)
    },
  )

  it.each(Object.entries(shapes))('changes and clears a %s one', async (_, shape) => {
    const { wrapper, config } = edit({ ...shape, macAddress: '02:00:5e:00:53:01' })
    await wrapper.get('#if-mac').setValue('02:00:5e:00:53:02')
    await wrapper.get('form').trigger('submit')
    expect(must(config.findInterface('eth1')).macAddress).toBe('02:00:5e:00:53:02')

    const again = edit({ ...shape, macAddress: '02:00:5e:00:53:01' })
    await again.wrapper.get('#if-mac').setValue('')
    await again.wrapper.get('form').trigger('submit')
    expect(must(again.config.findInterface('eth1'))).not.toHaveProperty('macAddress')
  })

  it('is not offered on a VLAN, and one there is dropped', async () => {
    const { wrapper, config } = edit({
      vlan: { parent: 'eth0', id: 10 },
      macAddress: '02:00:5e:00:53:01',
    })
    expect(wrapper.find('#if-mac').exists()).toBe(false)
    await wrapper.get('form').trigger('submit')
    expect(must(config.findInterface('eth1'))).not.toHaveProperty('macAddress')
  })
})
