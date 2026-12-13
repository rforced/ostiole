import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { api } from '@/lib/api'
import type { HostReport } from '@/lib/types.gen'
import { fixture } from '@/test/fixtures'
import HostPage from '@/views/system/HostPage.vue'

vi.mock('@/lib/api', () => ({
  api: { host: { status: vi.fn() } },
  ApiError: class ApiError extends Error {},
}))

const stubs = { RefreshButton: true }

/** A Rocky router with everything in place. */
function report(over = {}) {
  return {
    root: true,
    manager: 'dnf',
    distro: 'Rocky Linux 10.2',
    kernel: '6.12.0-55.el10',
    units: [
      { name: 'ostiole.service', active: 'active', enabled: 'enabled' },
      { name: 'ostiole-firewall.service', active: 'active', enabled: 'enabled' },
      { name: 'systemd-networkd.service', active: 'inactive', enabled: 'disabled' },
    ],
    present: { nft: true, dnsmasq: true, unbound: true, miniupnpd: false, pppd: true, tc: true },
    bluetooth: 'blocked',
    network: {
      backend: 'networkd',
      networkd: 'inactive',
      owned: false,
      managers: ['NetworkManager'],
    },
    firewalled: true,
    ...over,
  }
}

async function page(over = {}) {
  vi.mocked(api.host.status).mockResolvedValue(fixture<HostReport>(report(over)))
  const wrapper = mount(HostPage, { global: { stubs } })
  await flushPromises()
  return wrapper
}

describe('HostPage', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
  })

  it('says what this router is, unit by unit', async () => {
    const wrapper = await page()
    const text = wrapper.text()
    expect(text).toContain('Rocky Linux 10.2')
    expect(text).toContain('6.12.0-55.el10')
    expect(text).toContain('ostiole-firewall.service')
    expect(text).toContain('systemd-networkd.service')
    // The daemons the install script puts on, split into what is there
    // and what is not.
    expect(text).toContain('nft dnsmasq unbound pppd tc')
    expect(text).toContain('miniupnpd')
    expect(text).toContain('ostiole repair')
    expect(text).toContain('Bluetooth')
    expect(text).toContain('blocked')
  })

  it('says when Bluetooth is back, and what to run', async () => {
    const wrapper = await page({ bluetooth: 'loaded' })
    expect(wrapper.text()).toMatch(/Bluetooth\s+loaded\. Run ostiole repair as root\./)
  })

  it('names who owns the addresses', async () => {
    expect((await page()).text()).toContain('owned by NetworkManager')
    const owned = await page({
      network: {
        backend: 'networkd',
        networkd: 'active',
        owned: true,
        managers: ['NetworkManager'],
      },
    })
    expect(owned.text()).toContain('owned by Ostiole')
  })

  it('names the network service as the owner while a handover waits to be confirmed', async () => {
    const waiting = await page({
      network: {
        backend: 'networkd',
        networkd: 'active',
        owned: false,
        managers: ['NetworkManager'],
        pending: true,
      },
    })
    expect(waiting.text()).toContain('owned by the network service, waiting to be confirmed')
    expect(waiting.text()).not.toContain('owned by NetworkManager')
  })

  // The notice and the console say the same: no confirm, since networkd is not running.
  it('says the network service is stopped while a revert timer is armed', async () => {
    const stalled = await page({
      network: { backend: 'networkd', networkd: 'inactive', owned: false, pending: true },
    })
    expect(stalled.text()).toContain('the network service is stopped, with a revert timer armed')
    expect(stalled.text()).toContain('the revert puts the previous network manager back')
    expect(stalled.text()).not.toContain('waiting to be confirmed')
    expect(stalled.text()).not.toContain('owned by something Ostiole does not drive')
    expect(stalled.text()).not.toContain('--confirm')
  })

  it('says the old manager is coming back while a revert runs', async () => {
    const reverting = await page({
      network: {
        backend: 'networkd',
        networkd: 'active',
        owned: false,
        managers: ['NetworkManager'],
        pending: false,
        reverting: true,
      },
    })
    expect(reverting.text()).toContain('being returned to NetworkManager')
    expect(reverting.text()).not.toContain('waiting to be confirmed')
    expect(reverting.text()).not.toContain('owned by NetworkManager')
  })

  // The console says the same, `ostiole host`.
  it('says so when no manager Ostiole knows has the addresses', async () => {
    const unknown = await page({
      network: { backend: 'networkd', networkd: 'inactive', owned: false, pending: false },
    })
    expect(unknown.text()).toContain('owned by something Ostiole does not drive')
    expect(unknown.text()).not.toContain('owned by —')
  })

  it('says the addresses are changing hands while the switch runs', async () => {
    const switching = await page({
      network: {
        backend: 'networkd',
        networkd: 'active',
        owned: false,
        managers: ['NetworkManager'],
        pending: false,
        switching: true,
      },
    })
    expect(switching.text()).toContain('being handed to the network service')
    expect(switching.text()).not.toContain('owned by')
    expect(switching.text()).not.toContain('--confirm')
  })

  // A waiting handover is a console matter: the page says which command
  // settles it rather than offering a button that may drop the session.
  it('points a pending handover at the console', async () => {
    const wrapper = await page({
      network: { backend: 'networkd', networkd: 'active', owned: false, pending: true },
    })
    expect(wrapper.text()).toContain('ostiole takeover --network --confirm')
  })

  it('says the old manager still has the addresses, in the shared notice', async () => {
    const wrapper = await page()
    expect(wrapper.find('[role="note"]').text()).toContain(
      'Addressing is still with NetworkManager, so interface settings will not take effect.',
    )
    const owned = await page({
      network: { backend: 'networkd', networkd: 'active', owned: true },
    })
    expect(owned.text()).not.toContain('Addressing is still with')
  })

  it('says when the daemon is not root', async () => {
    const wrapper = await page({ root: false })
    expect(wrapper.text()).toContain('not running as root')
  })
})
