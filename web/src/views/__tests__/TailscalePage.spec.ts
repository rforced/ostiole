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
  TspkgStatus,
} from '@/lib/types.gen'
import { useTailscaleStatus } from '@/lib/tailscaleStatus'
import { useAuthStore } from '@/stores/auth'
import { useConfigStore } from '@/stores/config'
import { emptyConfig, fixture, iface, must } from '@/test/fixtures'
import PeersTab from '@/views/vpn/tailscale/PeersTab.vue'
import SettingsTab from '@/views/vpn/tailscale/SettingsTab.vue'
import TailscaleStatus from '@/views/vpn/tailscale/TailscaleStatus.vue'

vi.mock('@/lib/api', () => ({
  api: {
    tailscale: {
      status: vi.fn(),
      login: vi.fn(),
      relogin: vi.fn(),
      logout: vi.fn(),
      retryPackage: vi.fn(),
    },
  },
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

/** The package as a router that has run Tailscale a while has it. */
function pkg(over: Partial<TspkgStatus> = {}): TspkgStatus {
  return { state: 'installed', origin: 'tailscale', source: 'tailscale', applied: false, ...over }
}

function status(over: Partial<TsStatus> = {}): TsStatus {
  return {
    setUp: true,
    running: true,
    state: 'Running',
    ips: [],
    health: [],
    peers: [],
    package: pkg(),
    viaTailnet: false,
    ...over,
  }
}

/** A router where the package is not there, in the state given. */
const gone = (over: Partial<TspkgStatus> = {}) =>
  status({
    setUp: false,
    running: false,
    state: '',
    package: pkg({ state: 'absent', source: undefined, ...over }),
  })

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
    useAuthStore().user = { username: 'root', role: 'admin' } as Session
  })

  it('says the router cannot install Tailscale where nothing can run a job', async () => {
    const wrapper = await strip(gone({ state: 'unavailable' }))
    expect(wrapper.text()).toContain('This router cannot install Tailscale from here.')
    expect(wrapper.text()).not.toContain('repair')
  })

  it('leaves a daemon that is there to the node card when nothing can run a job', async () => {
    const both = config({ interfaces: [node()] })
    const wrapper = await strip(status({ package: pkg({ state: 'unavailable' }) }), {
      draft: both,
      saved: both,
    })
    expect(wrapper.text()).not.toContain('cannot install')
    expect(wrapper.text()).toContain('Node')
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

    const authUrl = 'https://login.tailscale.com/a/abc'
    vi.mocked(api.tailscale.login).mockResolvedValue(fixture<TailscaleLoginReply>({ authUrl }))
    vi.mocked(api.tailscale.status).mockResolvedValue(status({ state: 'NeedsLogin', authUrl }))
    await must(wrapper.findAll('button').find((b) => b.text() === 'Log in')).trigger('click')
    await flushPromises()
    expect(api.tailscale.login).toHaveBeenCalledWith('')
    const link = wrapper.find('a')
    expect(link.attributes('href')).toBe(authUrl)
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

  it('leaves the login to an administrator', async () => {
    useAuthStore().user = { username: 'ops', role: 'operator' } as Session
    const both = config({ interfaces: [node()] })
    const wrapper = await strip(status({ state: 'NeedsLogin' }), { draft: both, saved: both })
    const denied = 'Only an admin can log the router in.'
    for (const label of ['Log in', 'Log in with key']) {
      const b = must(wrapper.findAll('button').find((x) => x.text() === label))
      expect(b.attributes('disabled'), label).toBeDefined()
      expect(b.attributes('title'), label).toBe(denied)
    }
    const key = wrapper.get('#ts-auth-key')
    expect(key.attributes('disabled')).toBeDefined()
    expect(key.attributes('title')).toBe(denied)
    expect(api.tailscale.login).not.toHaveBeenCalled()
  })

  // The link signs the node in as whoever opens it.
  it.each([
    ['admin', true],
    ['operator', false],
    ['viewer', false],
  ] as const)('the login link, for a %s, is shown: %s', async (role, shown) => {
    useAuthStore().user = { username: 'who', role } as Session
    const link = 'https://login.tailscale.com/a/abc'
    const both = config({ interfaces: [node()] })
    const wrapper = await strip(status({ state: 'NeedsLogin', authUrl: link }), {
      draft: both,
      saved: both,
    })
    expect(wrapper.find(`a[href="${link}"]`).exists()).toBe(shown)
    expect(wrapper.text().includes(link)).toBe(shown)
    expect(wrapper.text().includes('Waiting for the login.')).toBe(shown)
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

  describe('cut-off and removed link states', () => {
    const on = () => config({ interfaces: [node()] })

    it.each([
      ['Starting', 'cut-off', 'cut-off', 'not connected'],
      ['NoState', 'cut-off', 'cut-off', 'not connected'],
      ['Starting', 'removed', 'removed', 'removed'],
      ['NoState', 'removed', 'removed', 'removed'],
      ['NeedsLogin', 'removed', 'needs-login', 'disconnected'],
      ['NeedsLogin', 'cut-off', 'needs-login', 'disconnected'],
      ['NeedsMachineAuth', 'removed', 'needs-approval', 'waiting for approval'],
      ['NeedsMachineAuth', 'cut-off', 'needs-approval', 'waiting for approval'],
      ['Stopped', 'removed', 'stopped', 'stopped'],
    ] as const)(
      'precedence: %s with link %s -> stage %s (%s)',
      async (daemonState, link, wantStage, wantWord) => {
        const both = on()
        await strip(status({ state: daemonState, link }), { draft: both, saved: both })
        const { stage, state } = useTailscaleStatus()
        expect(stage.value).toBe(wantStage)
        expect(state.value).toBe(wantWord)
      },
    )

    it('shows the cut-off notice and hides Log out and Log in again', async () => {
      const both = on()
      const wrapper = await strip(
        status({
          state: 'Running',
          link: 'cut-off',
          linkSince: '2026-12-12T12:00:00Z',
          dnsName: 'fw.tail1.ts.net.',
          ips: ['100.101.102.103'],
        }),
        { draft: both, saved: both },
      )
      expect(wrapper.text()).toContain("Not connected to Tailscale's servers since")
      expect(wrapper.text()).toContain('Devices already connected may keep working.')
      expect(wrapper.text()).toContain('fw.tail1.ts.net')
      expect(wrapper.findComponent(ConfirmButton).exists()).toBe(false)
      expect(wrapper.find('#ts-auth-key').exists()).toBe(false)
    })

    it('hides node facts when cut-off or removed in Starting', async () => {
      const both = on()
      const wrapper = await strip(
        status({
          state: 'Starting',
          link: 'removed',
          dnsName: 'fw.tail1.ts.net.',
          ips: ['100.101.102.103'],
        }),
        { draft: both, saved: both },
      )
      expect(wrapper.text()).toContain('This router was removed from the tailnet.')
      expect(wrapper.text()).not.toContain('fw.tail1.ts.net')
      expect(wrapper.findComponent(ConfirmButton).exists()).toBe(false)
    })

    it('clears authUrl when a status read carries none in any state', async () => {
      const both = on()
      const authUrl = 'https://login.tailscale.com/a/abc'
      const wrapper = await strip(status({ state: 'Starting', link: 'removed', authUrl }), {
        draft: both,
        saved: both,
      })
      expect(wrapper.find(`a[href="${authUrl}"]`).exists()).toBe(true)

      vi.mocked(api.tailscale.status).mockResolvedValue(
        status({ state: 'Starting', link: 'removed' }),
      )
      await useTailscaleStatus().read.run()
      await flushPromises()
      expect(wrapper.find(`a[href="${authUrl}"]`).exists()).toBe(false)
      expect(wrapper.text()).not.toContain('Waiting for the login.')
    })

    it.each([
      ['admin', true],
      ['operator', false],
      ['viewer', false],
    ] as const)('shows the link block in removed stage for %s: %s', async (role, shown) => {
      useAuthStore().user = { username: 'who', role } as Session
      const link = 'https://login.tailscale.com/a/reauth'
      const both = on()
      const wrapper = await strip(status({ state: 'Running', link: 'removed', authUrl: link }), {
        draft: both,
        saved: both,
      })
      expect(wrapper.find(`a[href="${link}"]`).exists()).toBe(shown)
      expect(wrapper.text().includes('Waiting for the login.')).toBe(shown)
    })

    it('runs relogin from the removed stage with link and with key', async () => {
      const both = on()
      const wrapper = await strip(status({ state: 'Running', link: 'removed' }), {
        draft: both,
        saved: both,
      })
      expect(wrapper.text()).toContain('The router joins as a new machine.')
      expect(wrapper.findComponent(ConfirmButton).exists()).toBe(false)

      const authUrl = 'https://login.tailscale.com/a/reauth'
      vi.mocked(api.tailscale.relogin).mockResolvedValue(fixture<TailscaleLoginReply>({ authUrl }))
      vi.mocked(api.tailscale.status).mockResolvedValue(
        status({ state: 'Starting', link: 'removed', authUrl }),
      )
      await must(wrapper.findAll('button').find((b) => b.text() === 'Log in again')).trigger(
        'click',
      )
      await flushPromises()
      expect(api.tailscale.relogin).toHaveBeenCalledWith('')
      expect(wrapper.find(`a[href="${authUrl}"]`).exists()).toBe(true)

      vi.mocked(api.tailscale.relogin).mockResolvedValue(
        fixture<TailscaleLoginReply>({ state: 'Running' }),
      )
      vi.mocked(api.tailscale.status).mockResolvedValue(status({ state: 'Running', link: 'ok' }))
      await wrapper.find('#ts-auth-key').setValue('tskey-auth-re')
      await wrapper.find('form').trigger('submit')
      await flushPromises()
      expect(api.tailscale.relogin).toHaveBeenCalledWith('tskey-auth-re')
    })

    it('hides Log in again for viewer and disables it for operator', async () => {
      const both = on()
      useAuthStore().user = { username: 'view', role: 'viewer' } as Session
      const viewer = await strip(status({ state: 'Running', link: 'removed' }), {
        draft: both,
        saved: both,
      })
      expect(viewer.find('#ts-auth-key').exists()).toBe(false)
      expect(viewer.findAll('button').find((b) => b.text() === 'Log in again')).toBeUndefined()

      useAuthStore().user = { username: 'ops', role: 'operator' } as Session
      const operator = await strip(status({ state: 'Running', link: 'removed' }), {
        draft: both,
        saved: both,
      })
      const denied = 'Only an admin can log the router in again.'
      for (const label of ['Log in again', 'Log in with key']) {
        const b = must(operator.findAll('button').find((x) => x.text() === label))
        expect(b.attributes('disabled'), label).toBeDefined()
        expect(b.attributes('title'), label).toBe(denied)
      }
      expect(operator.get('#ts-auth-key').attributes('disabled')).toBeDefined()
      expect(operator.get('#ts-auth-key').attributes('title')).toBe(denied)
      expect(api.tailscale.relogin).not.toHaveBeenCalled()
    })
  })
})

describe('TailscaleStatus package', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    useAuthStore().user = { username: 'root', role: 'admin' } as Session
  })

  const on = () => config({ interfaces: [node()] })
  const button = (wrapper: VueWrapper, label: string) =>
    wrapper.findAll('button').find((b) => b.text().startsWith(label))

  it('says where an install would come from before anything is installed', async () => {
    const wrapper = await strip(gone(), { draft: on() })
    expect(wrapper.text()).toContain(
      "Applying this installs Tailscale from Tailscale's package repository (pkgs.tailscale.com).",
    )
    expect(wrapper.text()).toContain("shows it this router's address and distribution")
  })

  it("names Arch's repositories where the package comes from the distribution", async () => {
    const wrapper = await strip(gone({ origin: 'distribution' }), { draft: on() })
    expect(wrapper.text()).toContain("Applying this installs Tailscale from Arch's repositories.")
    expect(wrapper.text()).not.toContain('pkgs.tailscale.com')
  })

  it('says nothing about an install while the draft has Tailscale off', async () => {
    const wrapper = await strip(gone())
    expect(wrapper.text()).toContain('Not joined.')
    expect(wrapper.text()).not.toContain('Applying this installs')
  })

  it.each([
    ['waiting-confirm-on', 'Tailscale is installed once the apply is confirmed.'],
    ['waiting-confirm-off', 'Tailscale is logged out and removed once the apply is confirmed.'],
    ['waiting-apply', 'Waiting for the pending apply to be confirmed or reverted.'],
    ['waiting-updates', 'Waiting for the package manager.'],
    ['blocked', 'An apply was left unfinished. Apply again, or restart Ostiole, and this goes on.'],
    ['unused', 'tailscaled is installed and not in use.'],
  ])('says %s', async (state, text) => {
    const wrapper = await strip(gone({ state }))
    expect(wrapper.text()).toContain(text)
  })

  it.each([
    ['installing', 'Installing Tailscale.'],
    ['removing', 'Removing Tailscale.'],
  ])('shows a spinner while %s', async (state, text) => {
    const wrapper = await strip(gone({ state }))
    expect(wrapper.text()).toContain(text)
    expect(wrapper.find('.animate-spin').exists()).toBe(true)
  })

  it('shows what a failed install said and when the next try is, and tries again on request', async () => {
    const wrapper = await strip(
      gone({
        state: 'install-failed',
        error: 'the repository could not be read',
        nextTry: '2026-12-12T10:00:00Z',
      }),
    )
    expect(wrapper.text()).toContain('Tailscale could not be installed')
    expect(wrapper.text()).toContain('the repository could not be read')
    expect(wrapper.text()).toContain('Next try at')

    vi.mocked(api.tailscale.retryPackage).mockResolvedValue(gone({ state: 'installing' }))
    await must(button(wrapper, 'Try again')).trigger('click')
    await flushPromises()
    expect(api.tailscale.retryPackage).toHaveBeenCalledTimes(1)
    expect(wrapper.text()).toContain('Installing Tailscale.')
    expect(button(wrapper, 'Try again')).toBeUndefined()
  })

  it('shows a failed removal the same way', async () => {
    const wrapper = await strip(
      status({ package: pkg({ state: 'remove-failed', error: 'dnf is busy' }) }),
      { draft: config(), saved: config() },
    )
    expect(wrapper.text()).toContain('Tailscale could not be removed')
    expect(wrapper.text()).toContain('dnf is busy')
    expect(button(wrapper, 'Try again')).toBeDefined()
  })

  it('offers an administrator the install when the package went missing', async () => {
    const wrapper = await strip(gone({ state: 'missing', applied: true }), { draft: on() })
    expect(wrapper.text()).toContain(
      'Tailscale is on in the configuration, and its package is not on this router.',
    )
    vi.mocked(api.tailscale.retryPackage).mockResolvedValue(gone({ state: 'installing' }))
    await must(button(wrapper, 'Install')).trigger('click')
    await flushPromises()
    expect(api.tailscale.retryPackage).toHaveBeenCalledTimes(1)
  })

  it('leaves the buttons to an administrator', async () => {
    useAuthStore().user = { username: 'ops', role: 'operator' } as Session
    const wrapper = await strip(gone({ state: 'missing', applied: true }), { draft: on() })
    const install = must(button(wrapper, 'Install'))
    expect(install.attributes('disabled')).toBeDefined()
    expect(install.attributes('title')).toBe('Only an admin can install Tailscale.')

    useAuthStore().user = { username: 'view', role: 'viewer' } as Session
    const viewer = await strip(gone({ state: 'install-failed', error: 'no route' }), {
      draft: on(),
    })
    expect(button(viewer, 'Try again')).toBeUndefined()
  })

  it('offers no login while the package is being removed', async () => {
    const both = on()
    const wrapper = await strip(
      status({ state: 'NeedsLogin', package: pkg({ state: 'removing' }) }),
      { draft: both, saved: both },
    )
    expect(wrapper.text()).toContain('Removing Tailscale.')
    expect(wrapper.find('#ts-auth-key').exists()).toBe(false)
    expect(button(wrapper, 'Log in')).toBeUndefined()
  })

  it('says where the package in use came from', async () => {
    const both = on()
    let wrapper = await strip(status(), { draft: both, saved: both })
    expect(wrapper.text()).toContain("Installed from Tailscale's package repository.")

    wrapper = await strip(
      status({ package: pkg({ source: 'distribution', origin: 'distribution' }) }),
      {
        draft: both,
        saved: both,
      },
    )
    expect(wrapper.text()).toContain("Installed from the distribution's repositories.")
    expect(wrapper.text()).not.toContain('Turn Tailscale off and on')
  })

  it('tells a router on the package it had before how to move to the repository', async () => {
    const both = on()
    const wrapper = await strip(status({ package: pkg({ source: 'existing' }) }), {
      draft: both,
      saved: both,
    })
    expect(wrapper.text()).toContain('This router runs the package it had before.')
    expect(wrapper.text()).toContain('That logs the router out.')
    expect(wrapper.find('[role="note"]').exists()).toBe(false)
  })

  it('raises the same line as a notice when the repository key could not be replaced', async () => {
    const both = on()
    const wrapper = await strip(
      status({ package: pkg({ source: 'existing', error: 'the key file is not writable' }) }),
      { draft: both, saved: both },
    )
    const notice = wrapper.get('[role="note"]')
    expect(notice.text()).toContain('This router runs the package it had before.')
    expect(notice.text()).toContain('the key file is not writable')
  })

  it('shows a failed key replacement on a router that uses the repository, and tries again on request', async () => {
    const both = on()
    const wrapper = await strip(
      status({
        package: pkg({
          error: 'the signing key could not be read',
          nextTry: '2026-12-12T10:00:00Z',
        }),
      }),
      { draft: both, saved: both },
    )
    const notice = wrapper.get('[role="note"]')
    expect(notice.text()).toContain("Tailscale's repository key could not be replaced.")
    expect(notice.text()).toContain('the signing key could not be read')
    expect(notice.text()).toContain('Next try at')
    expect(notice.text()).not.toContain('the package it had before')

    vi.mocked(api.tailscale.retryPackage).mockResolvedValue(status())
    await must(button(wrapper, 'Try again')).trigger('click')
    await flushPromises()
    expect(api.tailscale.retryPackage).toHaveBeenCalledTimes(1)
    expect(wrapper.find('[role="note"]').exists()).toBe(false)
  })

  it("leaves the key replacement's retry to an administrator", async () => {
    const both = on()
    const failedKey = status({ package: pkg({ error: 'the signing key could not be read' }) })
    useAuthStore().user = { username: 'ops', role: 'operator' } as Session
    const operator = await strip(failedKey, { draft: both, saved: both })
    const retry = must(button(operator, 'Try again'))
    expect(retry.attributes('disabled')).toBeDefined()
    expect(retry.attributes('title')).toBe('Only an admin can try the key replacement again.')

    useAuthStore().user = { username: 'view', role: 'viewer' } as Session
    const viewer = await strip(failedKey, { draft: both, saved: both })
    expect(viewer.get('[role="note"]').text()).toContain('the signing key could not be read')
    expect(button(viewer, 'Try again')).toBeUndefined()
  })

  it.each([
    ['failed: no route to host', 'The tailnet could not be told.'],
    ['not attempted', "This router's node key was deleted without telling the tailnet."],
    ['skipped', 'This router was not signed in when Tailscale was removed.'],
  ])('says after a removal whose logout was %s', async (logout, text) => {
    const wrapper = await strip(gone({ logout }))
    expect(wrapper.text()).toContain(text)
    expect(wrapper.text()).toContain('Remove it in the admin console if it is still listed.')
  })

  it('says nothing about the tailnet after a logout that went through', async () => {
    const wrapper = await strip(gone({ logout: 'ok' }))
    expect(wrapper.text()).not.toContain('admin console')
  })

  it('says nothing about the last removal once Tailscale is back', async () => {
    const both = on()
    const wrapper = await strip(status({ package: pkg({ logout: 'failed: no route to host' }) }), {
      draft: both,
      saved: both,
    })
    expect(wrapper.text()).not.toContain('admin console')
  })

  describe('turning it off', () => {
    const off = () => config({ interfaces: [{ ...node(), enabled: false }] })

    it('warns before the apply, only while the last apply left Tailscale on', async () => {
      const saved = on()
      let wrapper = await strip(status({ package: pkg({ applied: true }) }), {
        draft: off(),
        saved,
      })
      expect(wrapper.text()).toContain(
        'Applying this logs the router out and deletes its node key once the apply is confirmed, then removes Tailscale and its repository.',
      )
      expect(wrapper.text()).toContain('the router shows as a new machine')

      wrapper = await strip(status({ package: pkg({ applied: false }) }), { draft: off(), saved })
      expect(wrapper.text()).not.toContain('deletes its node key')
    })

    it('says nothing while the draft keeps Tailscale on', async () => {
      const both = on()
      const wrapper = await strip(status({ package: pkg({ applied: true }) }), {
        draft: both,
        saved: both,
      })
      expect(wrapper.text()).not.toContain('deletes its node key')
    })

    it('warns of a node deleted from the draft as well', async () => {
      const wrapper = await strip(status({ package: pkg({ applied: true }) }), {
        draft: config(),
        saved: on(),
      })
      expect(wrapper.text()).toContain('deletes its node key')
    })

    it('adds the tailnet sentence only for a client that came over it', async () => {
      const saved = on()
      let wrapper = await strip(status({ package: pkg({ applied: true }), viaTailnet: true }), {
        draft: off(),
        saved,
      })
      expect(wrapper.text()).toContain(
        'You are connected through Tailscale. This apply cannot be confirmed from here. Use another address.',
      )

      wrapper = await strip(status({ package: pkg({ applied: true }) }), { draft: off(), saved })
      expect(wrapper.text()).not.toContain('You are connected through Tailscale')
    })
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

  it('says the node key goes with the node, once Tailscale has been applied', () => {
    const store = useConfigStore()
    store.draft = config({ interfaces: [node()] })
    store.loaded = true
    const shared = useTailscaleStatus().status
    const asked = () =>
      mount(SettingsTab, { global: { stubs } }).findComponent(ConfirmButton).props('description')

    shared.value = status({ package: pkg({ applied: false }) })
    expect(asked()).toBe('')

    shared.value = status({ package: pkg({ applied: true }) })
    expect(asked()).toContain('logs the router out and deletes its node key')
    expect(asked()).not.toContain('You are connected through Tailscale')

    shared.value = status({ package: pkg({ applied: true }), viaTailnet: true })
    expect(asked()).toContain('You are connected through Tailscale.')
    shared.value = null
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
