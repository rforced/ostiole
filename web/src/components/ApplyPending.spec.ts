import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import ApplyPending from '@/components/ApplyPending.vue'
import { ApiError, api } from '@/lib/api'
import type { StatusReply } from '@/lib/types.gen'
import { useAuthStore } from '@/stores/auth'

const WARNING =
  "No confirmed configuration is kept. Reverting puts back the network, services and shaping files, but not the firewall or the router's own settings."
const REVERTED =
  "Reverted the network, services and shaping files, but not the firewall or the router's own settings."
const EXPIRED =
  "Not confirmed in time. The network, services and shaping files were restored, but not the firewall or the router's own settings."

const idleStatus: StatusReply = {
  configured: true,
  tableLoaded: true,
  network: 'none',
}

const norm = (s: string) => s.replace(/\s+/g, ' ').trim()

describe('ApplyPending with noFirewallRollback', () => {
  let pinia = createPinia()

  beforeEach(() => {
    pinia = createPinia()
    setActivePinia(pinia)
  })

  afterEach(() => {
    vi.restoreAllMocks()
  })

  it('shows the no-copy warning for both operators and read-only viewers', () => {
    const auth = useAuthStore()
    auth.user = {
      username: 'admin',
      role: 'admin',
      created: '2026-01-01T00:00:00Z',
      lastSeen: '2026-01-01T00:00:00Z',
      expires: '2026-01-02T00:00:00Z',
      mfa: false,
      address: '192.0.2.10',
    }
    const deadline = new Date(Date.now() + 60_000).toISOString()

    const adminView = mount(ApplyPending, {
      global: { plugins: [pinia] },
      props: { deadline, noFirewallRollback: true },
    })
    expect(norm(adminView.text())).toContain(WARNING)
    adminView.unmount()

    auth.user = { ...auth.user, username: 'viewer', role: 'viewer' }
    const viewerView = mount(ApplyPending, {
      global: { plugins: [pinia] },
      props: { deadline, noFirewallRollback: true },
    })
    expect(norm(viewerView.text())).toContain(WARNING)
    viewerView.unmount()
  })

  it('shows the files-only outcome line on revert', async () => {
    vi.spyOn(api.config, 'revert').mockResolvedValue(undefined)
    vi.spyOn(api, 'status').mockResolvedValue(idleStatus)
    const wrapper = mount(ApplyPending, {
      global: { plugins: [pinia] },
      props: {
        deadline: new Date(Date.now() + 60_000).toISOString(),
        noFirewallRollback: true,
      },
    })

    const revertBtn = wrapper.findAll('button').find((b) => b.text() === 'Revert now')
    if (!revertBtn) throw new Error('Revert now button not found')
    await revertBtn.trigger('click')
    await flushPromises()

    expect(norm(wrapper.text())).toContain(REVERTED)
    expect(wrapper.text()).not.toContain('previous configuration')
    wrapper.unmount()
  })

  it('shows the files-only outcome line on expiry', async () => {
    vi.spyOn(api.config, 'confirm').mockRejectedValue(new ApiError(409, 'no pending apply'))
    const wrapper = mount(ApplyPending, {
      global: { plugins: [pinia] },
      props: {
        deadline: new Date(Date.now() + 60_000).toISOString(),
        noFirewallRollback: true,
        settle: () => Promise.resolve('expired'),
      },
    })

    const confirmBtn = wrapper.findAll('button').find((b) => b.text() === 'Confirm')
    if (!confirmBtn) throw new Error('Confirm button not found')
    await confirmBtn.trigger('click')
    await flushPromises()

    expect(norm(wrapper.text())).toContain(EXPIRED)
    expect(wrapper.text()).not.toContain('previous configuration')
    wrapper.unmount()
  })
})
