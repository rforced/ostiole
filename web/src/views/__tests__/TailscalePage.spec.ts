import { flushPromises, mount } from '@vue/test-utils'
import type { VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import ConfirmButton from '@/components/ConfirmButton.vue'
import { api, type Session } from '@/lib/api'
import type {
  Config,
  Tailscale,
  TailscaleLoginReply,
  TailscaleStatus as TsStatus,
} from '@/lib/types.gen'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { emptyConfig, fixture, iface, must } from '@/test/fixtures'
import PeersTab from '@/views/vpn/tailscale/PeersTab.vue'
import SettingsTab from '@/views/vpn/tailscale/SettingsTab.vue'
import TailscaleStatus from '@/views/vpn/tailscale/TailscaleStatus.vue'

vi.mock('@/lib/api', () => ({
  api: { tailscale: { status: vi.fn(), login: vi.fn(), logout: vi.fn() } },
  ApiError: class ApiError extends Error {},
}))

const stubs = { ConfirmButton: true, RouterLink: true }

function node(over: Partial<Tailscale> = {}) {
  return iface({
    name: 'tailscale0',
    zone: 'tailnet',
    enabled: true,
    ipv4: { mode: 'none' },
    ipv6: { mode: 'none' },
    tailscale: { port: 41641, ...over },
  })
}

function config(over: Partial<Config> = {}): Config {
  return {
    ...emptyConfig(),
    zones: [{ name: 'wan', external: true }, { name: 'lan' }, { name: 'tailnet' }],
    interfaces: [
      iface({
        name: 'eth1',
        zone: 'lan',
        enabled: true,
        ipv4: { mode: 'static', address: '192.168.1.1/24' },
      }),
    ],
    rules: [],
    ...over,
  }
}

function status(over: Partial<TsStatus> = {}): TsStatus {
  return { setUp: true, running: true, state: 'Running', ips: [], health: [], peers: [], ...over }
}

/** Mounts the strip with a saved and a draft configuration of our choosing. */
async function strip(st: TsStatus, { draft = config(), saved = config() } = {}) {
  vi.mocked(api.tailscale.status).mockResolvedValue(st)
  const store = useConfigStore()
  store.draft = draft
  store.saved = saved
  store.loaded = true
  const wrapper = mount(TailscaleStatus, { global: { stubs } })
  await flushPromises()
  return wrapper
}

describe('TailscaleStatus', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  it('names the command when the daemon is not on the router', async () => {
    const wrapper = await strip(status({ setUp: false, running: false, state: '' }))
    expect(wrapper.text()).toContain('ostiole repair --tailscale')
  })

  it('says the router has not joined when the draft has no interface', async () => {
    const wrapper = await strip(status({ running: false, state: '' }))
    expect(wrapper.text()).toContain('Not joined.')
  })

  it('asks for an apply while the interface is only in the draft', async () => {
    const wrapper = await strip(status({ running: false, state: '' }), {
      draft: config({ interfaces: [node()] }),
    })
    expect(wrapper.text()).toContain('Apply the draft to start it.')
  })

  // Deleting the node is a draft edit until it is applied, and the router
  // is still on the tailnet until then.
  it('stays connected while the node is gone only from the draft', async () => {
    const saved = config({ interfaces: [node()] })
    const wrapper = await strip(status(), { saved })
    expect(wrapper.text()).not.toContain('Not joined.')
    expect(wrapper.text()).toContain('Node')
  })

  it('offers both ways in when the node is not logged in', async () => {
    const both = config({ interfaces: [node()] })
    const wrapper = await strip(status({ state: 'NeedsLogin' }), { draft: both, saved: both })
    expect(wrapper.find('#ts-auth-key').exists()).toBe(true)

    vi.mocked(api.tailscale.login).mockResolvedValue(
      fixture<TailscaleLoginReply>({ authUrl: 'https://login.tailscale.com/a/abc' }),
    )
    await must(wrapper.findAll('button').find((b) => b.text() === 'Log in')).trigger('click')
    await flushPromises()
    expect(api.tailscale.login).toHaveBeenCalledWith('')
    const link = wrapper.find('a')
    expect(link.attributes('href')).toBe('https://login.tailscale.com/a/abc')
    expect(wrapper.text()).toContain('Waiting for the login.')
  })

  it('shows the node and its tailnet once it is up', async () => {
    const both = config({ interfaces: [node()] })
    const wrapper = await strip(
      status({
        dnsName: 'fw.tail1.ts.net.',
        ips: ['100.101.102.103'],
        tailnet: 'example.com',
        keyExpiry: new Date(Date.now() + 3 * 86400000).toISOString(),
      }),
      { draft: both, saved: both },
    )
    expect(wrapper.text()).toContain('fw.tail1.ts.net')
    expect(wrapper.text()).not.toContain('ts.net.')
    expect(wrapper.text()).toContain('100.101.102.103')
    expect(wrapper.text()).toContain('example.com')
    expect(wrapper.text()).toContain('expires')
  })

  it('says stopped when the daemon is not answering', async () => {
    const both = config({ interfaces: [node()] })
    const wrapper = await strip(status({ running: false, state: '' }), { draft: both, saved: both })
    expect(wrapper.text()).toContain('Stopped.')
  })

  it('waits for approval instead of offering a login', async () => {
    const both = config({ interfaces: [node()] })
    const wrapper = await strip(status({ state: 'NeedsMachineAuth' }), {
      draft: both,
      saved: both,
    })
    expect(wrapper.text()).toContain('Approve this router in the admin console.')
    expect(wrapper.find('#ts-auth-key').exists()).toBe(false)
  })

  it('logs in with a key and forgets it', async () => {
    const both = config({ interfaces: [node()] })
    const wrapper = await strip(status({ state: 'NeedsLogin' }), { draft: both, saved: both })
    vi.mocked(api.tailscale.login).mockResolvedValue(
      fixture<TailscaleLoginReply>({ state: 'Running' }),
    )
    await wrapper.find('#ts-auth-key').setValue('tskey-auth-abc')
    await wrapper.find('form').trigger('submit')
    await flushPromises()
    expect(api.tailscale.login).toHaveBeenCalledWith('tskey-auth-abc')
    expect(wrapper.find<HTMLInputElement>('#ts-auth-key').element.value).toBe('')
  })

  it('logs out through the confirmation', async () => {
    const both = config({ interfaces: [node()] })
    const wrapper = await strip(status({ dnsName: 'fw.tail1.ts.net.' }), {
      draft: both,
      saved: both,
    })
    vi.mocked(api.tailscale.logout).mockResolvedValue(status({ state: 'NeedsLogin' }))
    wrapper.findComponent(ConfirmButton).vm.$emit('confirm')
    await flushPromises()
    expect(api.tailscale.logout).toHaveBeenCalled()
    // Logged out, the card is back to offering a way in.
    expect(wrapper.find('#ts-auth-key').exists()).toBe(true)
  })

  it('says nothing about a key that is nowhere near expiring', async () => {
    const both = config({ interfaces: [node()] })
    const wrapper = await strip(
      status({ keyExpiry: new Date(Date.now() + 180 * 86400000).toISOString() }),
      { draft: both, saved: both },
    )
    expect(wrapper.text()).not.toContain('expires')
  })
})

function bodyRows(wrapper: VueWrapper) {
  return wrapper.findAll('tbody tr')
}

describe('Tailscale PeersTab', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  // A peer's DERP home region is set whether or not anything is relayed
  // through it, and the direct endpoint is cleared when the connection
  // goes idle. Reading either on its own calls an idle direct peer
  // relayed, which is what `tailscale status` on that peer contradicts.
  it('names the path only while traffic is flowing', async () => {
    vi.mocked(api.tailscale.status).mockResolvedValue(
      status({
        peers: [
          {
            hostName: 'direct',
            ips: [],
            routes: [],
            online: true,
            active: true,
            relay: 'ord',
            directAddr: '203.0.113.9:41641',
          },
          { hostName: 'relayed', ips: [], routes: [], online: true, active: true, relay: 'ord' },
          { hostName: 'dozing', ips: [], routes: [], online: true, active: false, relay: 'ord' },
        ],
      }),
    )
    const wrapper = mount(PeersTab, { global: { stubs } })
    await flushPromises()

    const rows = bodyRows(wrapper)
    expect(must(rows[0]).text()).toContain('direct 203.0.113.9:41641')
    expect(must(rows[1]).text()).toContain('relay ord')
    expect(must(rows[2]).text()).toContain('idle')
    expect(must(rows[2]).text()).not.toContain('relay')
  })

  // "online" and "last seen 20 minutes ago" cannot both be the answer.
  it('keeps a last seen time for the peers that are not there', async () => {
    const at = new Date(Date.now() - 3600000).toISOString()
    vi.mocked(api.tailscale.status).mockResolvedValue(
      status({
        peers: [
          { hostName: 'here', ips: [], routes: [], online: true, active: false, lastSeen: at },
          { hostName: 'gone', ips: [], routes: [], online: false, active: false, lastSeen: at },
        ],
      }),
    )
    const wrapper = mount(PeersTab, { global: { stubs } })
    await flushPromises()

    const rows = bodyRows(wrapper)
    expect(must(must(rows[0]).findAll('td')[3]).text()).toBe('—')
    expect(must(must(rows[1]).findAll('td')[3]).text()).not.toBe('—')
  })
})

describe('Tailscale SettingsTab', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    useAuthStore().user = { username: 'root', role: 'admin' } as Session
  })

  it('joins a tailnet with the daemon-owned defaults', async () => {
    const store = useConfigStore()
    store.draft = config()
    store.loaded = true
    const wrapper = mount(SettingsTab, { global: { stubs } })

    await wrapper.find('button').trigger('click')
    expect(store.tailscale).toMatchObject({
      name: 'tailscale0',
      enabled: true,
      zone: 'lan',
      ipv4: { mode: 'none' },
      ipv6: { mode: 'none' },
      tailscale: { port: 41641 },
    })
  })

  it('offers a zone its networks as routes, masked', async () => {
    const store = useConfigStore()
    store.draft = config({ interfaces: [...(config().interfaces ?? []), node()] })
    store.loaded = true
    const wrapper = mount(SettingsTab, { global: { stubs } })

    const button = wrapper.findAll('button').find((b) => b.text() === "Add lan's networks")
    await must(button).trigger('click')
    expect(must(must(store.tailscale).tailscale).advertiseRoutes).toEqual(['192.168.1.0/24'])
  })

  it('removes the node through the typed confirmation', async () => {
    const store = useConfigStore()
    store.draft = config({ interfaces: [...(config().interfaces ?? []), node()] })
    store.loaded = true
    const wrapper = mount(SettingsTab, { global: { stubs } })

    const confirm = wrapper.findComponent(ConfirmButton)
    expect(confirm.props('typed')).toBe('tailscale0')
    confirm.vm.$emit('confirm')
    await flushPromises()
    expect(store.tailscale).toBeNull()
    expect(store.interfaces.map((i) => i.name)).toEqual(['eth1'])
  })

  it('drops a preference from the draft when it is cleared', async () => {
    const store = useConfigStore()
    store.draft = config({ interfaces: [node({ hostname: 'gateway' })] })
    store.loaded = true
    const wrapper = mount(SettingsTab, { global: { stubs } })

    await wrapper.find('#ts-hostname').setValue('')
    expect('hostname' in must(must(store.tailscale).tailscale)).toBe(false)
  })

  it('leaves joining a tailnet to an administrator', async () => {
    useAuthStore().user = { username: 'ops', role: 'operator' } as Session
    const store = useConfigStore()
    store.draft = config()
    store.loaded = true
    const wrapper = mount(SettingsTab, { global: { stubs } })

    const join = wrapper.get('button')
    expect(join.attributes('disabled')).toBeDefined()
    expect(join.attributes('title')).toBe('Only an admin can join a tailnet.')
    await join.trigger('click')
    expect(store.tailscale).toBeNull()
  })

  it('leaves the switch and Delete to an administrator', () => {
    const store = useConfigStore()
    store.draft = config({ interfaces: [node()] })
    store.loaded = true
    const turnedOn = () => mount(SettingsTab, { global: { stubs } })

    const admin = turnedOn()
    expect(admin.get('input[role="switch"]').attributes('disabled')).toBeUndefined()
    expect(admin.findComponent(ConfirmButton).props('disabled')).toBe(false)
    expect(admin.findComponent(ConfirmButton).attributes('title')).toBeUndefined()

    useAuthStore().user = { username: 'ops', role: 'operator' } as Session
    const operator = turnedOn()
    const toggle = operator.get('input[role="switch"]')
    expect(toggle.attributes('disabled')).toBeDefined()
    expect(toggle.element.closest('[title]')?.getAttribute('title')).toBe(
      'Only an admin can turn Tailscale on or off.',
    )
    const del = operator.findComponent(ConfirmButton)
    expect(del.props('disabled')).toBe(true)
    expect(del.attributes('title')).toBe('Only an admin can delete the Tailscale interface.')
  })
})
