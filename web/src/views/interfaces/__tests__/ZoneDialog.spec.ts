import { mount } from '@vue/test-utils'
import type { VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it } from 'vitest'

import type { Zone } from '@/lib/types.gen'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import ZoneDialog from '@/views/interfaces/ZoneDialog.vue'
import { configOf, emptyConfig, must, sessionOf } from '@/test/fixtures'

const stubs = {
  AppDialog: {
    props: ['open', 'title', 'description'],
    template: '<div><slot /><slot name="footer" /></div>',
  },
}

function open(zone: Zone | null, role: string) {
  useAuthStore().user = sessionOf({ username: role, role })
  useConfigStore().replaceDraft(
    configOf({
      version: 11,
      zones: [{ name: 'lan', antiLockout: { enabled: true } }],
      interfaces: [],
      rules: [],
    }),
  )
  return mount(ZoneDialog, { props: { open: true, zone }, global: { stubs } })
}

const antiLockout = (w: VueWrapper) =>
  must(
    w
      .findAll('input[type="checkbox"]')
      .find((i) => i.element.parentElement?.textContent?.includes('Anti-lockout')),
  )

// Anti-lockout keeps the management ports open, so only an admin may move
// it, and it is kept by zone name, so renaming such a zone moves it too.
describe('ZoneDialog anti-lockout', () => {
  beforeEach(() => setActivePinia(createPinia()))

  it('keeps anti-lockout and the zone it holds from an operator', () => {
    const w = open({ name: 'lan', antiLockout: { enabled: true } }, 'operator')
    expect(antiLockout(w).attributes('disabled')).toBeDefined()
    expect(w.get('#zone-name').attributes('disabled')).toBeDefined()
    expect(w.text()).toContain('Only an admin can rename a zone with anti-lockout.')
  })

  it('lets an operator add a zone without it', () => {
    const w = open(null, 'operator')
    expect(antiLockout(w).attributes('disabled')).toBeDefined()
    expect(w.get('#zone-name').attributes('disabled')).toBeUndefined()
  })

  it('leaves both to an admin', () => {
    const w = open({ name: 'lan', antiLockout: { enabled: true } }, 'admin')
    expect(antiLockout(w).attributes('disabled')).toBeUndefined()
    expect(w.get('#zone-name').attributes('disabled')).toBeUndefined()
  })

  it('warns when anti-lockout is enabled on a zone whose interface blocks private sources', () => {
    useAuthStore().user = sessionOf({ username: 'admin', role: 'admin' })
    useConfigStore().replaceDraft(
      configOf({
        version: 16,
        zones: [{ name: 'wan', external: true, antiLockout: { enabled: true } }],
        interfaces: [
          {
            name: 'eth0',
            zone: 'wan',
            enabled: true,
            blockPrivate: true,
            ipv4: { mode: 'dhcp' },
            ipv6: { mode: 'none' },
          },
        ],
        rules: [],
      }),
    )
    const w = mount(ZoneDialog, {
      props: { open: true, zone: { name: 'wan', external: true, antiLockout: { enabled: true } } },
      global: { stubs },
    })
    expect(w.text()).toContain('Blocking private sources is on for eth0 and runs ahead of')
  })
})

const sources = (w: VueWrapper) => w.find<HTMLInputElement>('#zone-sources')

/** Mounts the dialog on a zone of a saved configuration, the way the Zones tab does. */
function openSaved(zone: Zone, role: string) {
  const config = useConfigStore()
  useAuthStore().user = sessionOf({ username: role, role })
  const cfg = { ...emptyConfig(), zones: [zone] }
  config.saved = cfg
  config.replaceDraft(cfg)
  const w = mount(ZoneDialog, {
    props: { open: true, zone: must(config.zones[0]) },
    global: { stubs },
  })
  return { w, config }
}

describe('ZoneDialog management sources', () => {
  beforeEach(() => setActivePinia(createPinia()))

  it.each([
    ['no block', { name: 'lan' }],
    ['an unlimited block', { name: 'lan', antiLockout: { enabled: true } }],
    [
      'a source list',
      { name: 'lan', antiLockout: { enabled: true, sources: ['198.51.100.7', '203.0.113.0/24'] } },
    ],
  ] satisfies [string, Zone][])(
    'leaves a zone with %s as it was on an untouched save',
    async (_, zone) => {
      const { w, config } = openSaved(zone, 'admin')
      await w.get('form').trigger('submit')
      expect(config.zones[0]).toEqual(zone)
      expect(config.dirty).toBe(false)
    },
  )

  it('shows the saved list and nothing while the tick is off', () => {
    const { w } = openSaved(
      { name: 'lan', antiLockout: { enabled: true, sources: ['198.51.100.7', '203.0.113.0/24'] } },
      'admin',
    )
    expect(sources(w).element.value).toBe('198.51.100.7, 203.0.113.0/24')
    expect(w.text()).toContain('Empty means any address.')
    expect(openSaved({ name: 'lan' }, 'admin').w.find('#zone-sources').exists()).toBe(false)
  })

  it('writes the list an admin types, and none when it is emptied', async () => {
    const { w, config } = openSaved({ name: 'lan', antiLockout: { enabled: true } }, 'admin')
    await sources(w).setValue('192.0.2.0/24, 2001:db8::/32  198.51.100.7')
    await w.get('form').trigger('submit')
    expect(config.zones[0]?.antiLockout).toEqual({
      enabled: true,
      sources: ['192.0.2.0/24', '2001:db8::/32', '198.51.100.7'],
    })
    await sources(w).setValue('')
    await w.get('form').trigger('submit')
    expect(config.zones[0]?.antiLockout).toEqual({ enabled: true })
  })

  it('drops the list with the tick', async () => {
    const { w, config } = openSaved(
      { name: 'lan', antiLockout: { enabled: true, sources: ['198.51.100.7'] } },
      'admin',
    )
    await antiLockout(w).setValue(false)
    expect(w.find('#zone-sources').exists()).toBe(false)
    await w.get('form').trigger('submit')
    expect(config.zones[0]?.antiLockout).toBeUndefined()
  })

  it('writes an operator edit of the description with the list as it was', async () => {
    const zone: Zone = {
      name: 'lan',
      antiLockout: { enabled: true, sources: ['198.51.100.7'] },
    }
    const { w, config } = openSaved(zone, 'operator')
    expect(sources(w).attributes('disabled')).toBeDefined()
    await w.get('#zone-desc').setValue('Office')
    await w.get('form').trigger('submit')
    expect(config.zones[0]).toEqual({ ...zone, description: 'Office' })
  })
})

const toggle = (w: VueWrapper, label: string) =>
  w
    .findAll<HTMLInputElement>('input[type="checkbox"]')
    .find((i) => i.element.parentElement?.textContent?.includes(label))

describe('ZoneDialog drop silently', () => {
  beforeEach(() => setActivePinia(createPinia()))

  it.each([
    ['no flag', { name: 'lan' }],
    ['the flag set', { name: 'lan', dropSilently: true }],
    ['external with the flag stored', { name: 'wan', external: true, dropSilently: true }],
  ] satisfies [string, Zone][])(
    'leaves a zone with %s as it was on an untouched save',
    async (_, zone) => {
      const { w, config } = openSaved(zone, 'admin')
      await w.get('form').trigger('submit')
      expect(config.zones[0]).toEqual(zone)
      expect(config.dirty).toBe(false)
    },
  )

  it('writes true when ticked and removes the key when unticked', async () => {
    const { w, config } = openSaved({ name: 'lan' }, 'admin')
    await must(toggle(w, 'Drop silently')).setValue(true)
    await w.get('form').trigger('submit')
    expect(config.zones[0]).toEqual({ name: 'lan', dropSilently: true })

    await must(toggle(w, 'Drop silently')).setValue(false)
    await w.get('form').trigger('submit')
    expect(config.zones[0]).toEqual({ name: 'lan' })
    expect('dropSilently' in must(config.zones[0])).toBe(false)
  })

  it('hides the toggle while External is on and restores its state when unticked', async () => {
    const { w, config } = openSaved({ name: 'lan', dropSilently: true }, 'admin')
    expect(must(toggle(w, 'Drop silently')).element.checked).toBe(true)

    await must(toggle(w, 'External')).setValue(true)
    expect(toggle(w, 'Drop silently')).toBeUndefined()

    await must(toggle(w, 'External')).setValue(false)
    expect(must(toggle(w, 'Drop silently')).element.checked).toBe(true)

    await w.get('form').trigger('submit')
    expect(config.zones[0]).toEqual({ name: 'lan', dropSilently: true })
  })

  it('lets an operator tick Drop silently and save', async () => {
    const { w, config } = openSaved({ name: 'lan' }, 'operator')
    const box = must(toggle(w, 'Drop silently'))
    expect(box.attributes('disabled')).toBeUndefined()
    await box.setValue(true)
    await w.get('form').trigger('submit')
    expect(config.zones[0]).toEqual({ name: 'lan', dropSilently: true })
  })

  it('keeps dropSilently when External is ticked and saved while on', async () => {
    const { w, config } = openSaved({ name: 'lan', dropSilently: true }, 'admin')
    await must(toggle(w, 'External')).setValue(true)
    expect(toggle(w, 'Drop silently')).toBeUndefined()
    await w.get('form').trigger('submit')
    expect(config.zones[0]).toEqual({ name: 'lan', external: true, dropSilently: true })
  })
})
